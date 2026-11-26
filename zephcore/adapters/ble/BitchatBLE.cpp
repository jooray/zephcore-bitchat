/*
 * SPDX-License-Identifier: MIT
 * Bitchat BLE adapter: service F47B5E2D-4A9E-4C5A-9B3F-8E1D2C3A4B5C with one
 * read/write/notify characteristic A1B2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C5D.
 *
 * Bitchat does not pair: the attributes are open and no security is ever
 * requested. The service UUID is in the advertisement (the apps filter on
 * it), the name in the scan response. Advertising restarts after every
 * connection while a slot is free (CONFIG_BT_MAX_CONN), so several phones
 * can join. Identity address as everywhere (ADR 0004).
 */

#include "BitchatBLE.h"

#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/settings/settings.h>
#include <zephyr/logging/log.h>
#include <helpers/pm_sleep_guard.h>

LOG_MODULE_REGISTER(zephcore_bitchat_ble, CONFIG_ZEPHCORE_BLE_LOG_LEVEL);

#define NAME_MAX 29
#define RX_QUEUE_DEPTH 4
/* Room for a full REQUEST_SYNC burst plus an announce and a live message */
#define TX_QUEUE_DEPTH (BITCHAT_HISTORY_SLOTS + 2)
#define TX_MAX 256               /* largest packet the bridge sends (a cached sync reply) */
#define TX_RETRY_MS 20
#define TX_GIVE_UP_MS 2000       /* a packet no buffer frees up for is dropped */
#define SUB_ANNOUNCE_DELAY_MS 100 /* wait for CCC commit and ATT MTU exchange */

#define BITCHAT_SVC_UUID_VAL BT_UUID_128_ENCODE(0xF47B5E2D, 0x4A9E, 0x4C5A, 0x9B3F, 0x8E1D2C3A4B5C)
#define BITCHAT_CHR_UUID_VAL BT_UUID_128_ENCODE(0xA1B2C3D4, 0xE5F6, 0x4A5B, 0x8C9D, 0x0E1F2A3B4C5D)

static const struct bt_uuid_128 svc_uuid = BT_UUID_INIT_128(BITCHAT_SVC_UUID_VAL);
static const struct bt_uuid_128 chr_uuid = BT_UUID_INIT_128(BITCHAT_CHR_UUID_VAL);

struct rx_packet {
	uint16_t len;
	uint8_t data[BITCHAT_BLE_RX_MAX];
};
struct tx_packet {
	uint16_t len;
	uint8_t data[TX_MAX];
};

/* Written packets: the BT RX thread fills a slot in place, the mesh thread reads
 * it in place (single producer, single consumer, no copy on the BT stack) */
static struct rx_packet s_rx_ring[RX_QUEUE_DEPTH];
static atomic_t s_rx_head;  /* next slot to read, mesh thread */
static atomic_t s_rx_tail;  /* next slot to fill, BT RX thread */

K_MSGQ_DEFINE(bitchat_tx_q, sizeof(struct tx_packet), TX_QUEUE_DEPTH, 4);

static void (*s_on_event)(void);
static atomic_t s_subscribed;
static atomic_t s_conn_count;
static atomic_t s_adv_running;
static atomic_t s_sleep_held;
static bool s_started;

static char s_name[NAME_MAX + 1];
static const uint8_t s_flags = BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR;
static const uint8_t s_svc_uuid_ad[] = { BITCHAT_SVC_UUID_VAL };
static struct bt_data s_ad[2];
static struct bt_data s_sd[1];

/* ========== GATT ========== */

static ssize_t chr_read(struct bt_conn *conn, const struct bt_gatt_attr *attr, void *buf,
			uint16_t len, uint16_t offset)
{
	/* The apps only write and subscribe; reads return an empty value */
	return bt_gatt_attr_read(conn, attr, buf, len, offset, NULL, 0);
}

static ssize_t chr_write(struct bt_conn *conn, const struct bt_gatt_attr *attr, const void *buf,
			 uint16_t len, uint16_t offset, uint8_t flags)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(attr);
	ARG_UNUSED(flags);

	if (offset != 0) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
	}
	if (len == 0 || len > BITCHAT_BLE_RX_MAX) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
	}
	/* One write is one Bitchat packet (the apps fragment above the ATT MTU) */
	atomic_val_t tail = atomic_get(&s_rx_tail);
	if (tail - atomic_get(&s_rx_head) >= RX_QUEUE_DEPTH) {
		LOG_WRN("rx queue full, packet dropped");
		return len;
	}
	struct rx_packet *slot = &s_rx_ring[((uint32_t)tail) % RX_QUEUE_DEPTH];
	slot->len = len;
	memcpy(slot->data, buf, len);
	atomic_set(&s_rx_tail, tail + 1);
	if (s_on_event) {
		s_on_event();
	}
	return len;
}

static void sub_notify_work_fn(struct k_work *work)
{
	ARG_UNUSED(work);
	atomic_set(&s_subscribed, 1);
	if (s_on_event) {
		s_on_event();
	}
}
static K_WORK_DELAYABLE_DEFINE(sub_notify_work, sub_notify_work_fn);

static ssize_t ccc_write(struct bt_conn *conn, const struct bt_gatt_attr *attr, uint16_t value)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(attr);
	/* gatt.c commits cfg->value AFTER ccc_write() returns, and the phone may
	 * still be finishing its ATT MTU exchange: defer the wakeup briefly. */
	if (value & BT_GATT_CCC_NOTIFY) {
		k_work_reschedule(&sub_notify_work, K_MSEC(SUB_ANNOUNCE_DELAY_MS));
	}
	return sizeof(value);
}

BT_GATT_SERVICE_DEFINE(bitchat_svc,
	BT_GATT_PRIMARY_SERVICE(&svc_uuid),
	BT_GATT_CHARACTERISTIC(&chr_uuid.uuid,
		BT_GATT_CHRC_READ | BT_GATT_CHRC_WRITE | BT_GATT_CHRC_WRITE_WITHOUT_RESP |
		BT_GATT_CHRC_NOTIFY,
		BT_GATT_PERM_READ | BT_GATT_PERM_WRITE,
		chr_read, chr_write, NULL),
	BT_GATT_CCC_WITH_WRITE_CB(NULL, ccc_write, BT_GATT_PERM_READ | BT_GATT_PERM_WRITE),
);

/* attrs: 0 service, 1 characteristic declaration, 2 value, 3 CCC */
#define CHR_VALUE_ATTR (&bitchat_svc.attrs[2])

/* ========== notifications (system work queue) ========== */

static struct tx_packet s_tx_cur;
static bool s_tx_cur_valid;
static uint32_t s_tx_done_mask;  /* connections (by index) finished with s_tx_cur */
static int64_t s_tx_started;

struct notify_ctx {
	bool busy;
};

static void notify_one(struct bt_conn *conn, void *user_data)
{
	struct notify_ctx *ctx = (struct notify_ctx *)user_data;
	uint32_t bit = BIT(bt_conn_index(conn));

	if (s_tx_done_mask & bit) {
		return;
	}
	struct bt_conn_info info;
	if (bt_conn_get_info(conn, &info) != 0 || info.state != BT_CONN_STATE_CONNECTED ||
	    !bt_gatt_is_subscribed(conn, CHR_VALUE_ATTR, BT_GATT_CCC_NOTIFY)) {
		s_tx_done_mask |= bit;
		return;
	}
	uint16_t mtu = bt_gatt_get_mtu(conn);
	if (mtu <= 3 || s_tx_cur.len > mtu - 3) {
		LOG_WRN("notify dropped: len %u > mtu-3 (%u)", s_tx_cur.len, mtu > 3 ? mtu - 3 : 0);
		s_tx_done_mask |= bit;
		return;
	}
	int err = bt_gatt_notify(conn, CHR_VALUE_ATTR, s_tx_cur.data, s_tx_cur.len);
	if (err == -ENOMEM || err == -EAGAIN) {
		ctx->busy = true;
		return;
	}
	if (err) {
		LOG_DBG("notify failed: %d", err);
	}
	s_tx_done_mask |= bit;
}

static void tx_work_fn(struct k_work *work);
static K_WORK_DELAYABLE_DEFINE(tx_work, tx_work_fn);

static void tx_work_fn(struct k_work *work)
{
	ARG_UNUSED(work);
	for (;;) {
		if (!s_tx_cur_valid) {
			if (k_msgq_get(&bitchat_tx_q, &s_tx_cur, K_NO_WAIT) != 0) {
				return;
			}
			s_tx_cur_valid = true;
			s_tx_done_mask = 0;
			s_tx_started = k_uptime_get();
		}
		struct notify_ctx ctx = { false };
		bt_conn_foreach(BT_CONN_TYPE_LE, notify_one, &ctx);
		if (ctx.busy && k_uptime_get() - s_tx_started < TX_GIVE_UP_MS) {
			k_work_reschedule(&tx_work, K_MSEC(TX_RETRY_MS));
			return;
		}
		if (ctx.busy) {
			LOG_WRN("notify buffers stayed full, packet dropped");
		}
		s_tx_cur_valid = false;
	}
}

bool BitchatBLELink::broadcast(const uint8_t *data, size_t len)
{
	if (len == 0 || len > TX_MAX || atomic_get(&s_conn_count) == 0) {
		return false;
	}
	struct tx_packet p;
	p.len = (uint16_t)len;
	memcpy(p.data, data, len);
	if (k_msgq_put(&bitchat_tx_q, &p, K_NO_WAIT) != 0) {
		LOG_WRN("tx queue full, packet dropped");
		return false;
	}
	k_work_schedule(&tx_work, K_NO_WAIT);
	return true;
}

static void count_subscribed(struct bt_conn *conn, void *user_data)
{
	if (bt_gatt_is_subscribed(conn, CHR_VALUE_ATTR, BT_GATT_CCC_NOTIFY)) {
		(*(int *)user_data)++;
	}
}

bool BitchatBLELink::hasSubscriber()
{
	if (atomic_get(&s_conn_count) == 0) {
		return false;
	}
	int n = 0;
	bt_conn_foreach(BT_CONN_TYPE_LE, count_subscribed, &n);
	return n > 0;
}

/* ========== advertising ========== */

static void adv_start(void)
{
	if (!s_started) {
		return;
	}
	struct bt_le_adv_param param = {
		.id = BT_ID_DEFAULT,
		.options = BT_LE_ADV_OPT_CONN | BT_LE_ADV_OPT_USE_IDENTITY,
		.interval_min = CONFIG_ZEPHCORE_BLE_ADV_SLOW_INTERVAL,
		.interval_max = CONFIG_ZEPHCORE_BLE_ADV_SLOW_INTERVAL,
	};
	int err = bt_le_adv_start(&param, s_ad, ARRAY_SIZE(s_ad), s_sd, ARRAY_SIZE(s_sd));
	if (err == 0 || err == -EALREADY) {
		atomic_set(&s_adv_running, 1);
	} else {
		/* -ENOMEM: every connection slot is taken; recycled() restarts it */
		atomic_set(&s_adv_running, 0);
		if (err != -ENOMEM) {
			LOG_WRN("adv start failed: %d", err);
		}
	}
}

static void adv_work_fn(struct k_work *work)
{
	ARG_UNUSED(work);
	adv_start();
}
static K_WORK_DEFINE(adv_work, adv_work_fn);

static void connected(struct bt_conn *conn, uint8_t err)
{
	ARG_UNUSED(conn);
	if (err) {
		return;
	}
	if (atomic_inc(&s_conn_count) == 0 && atomic_cas(&s_sleep_held, 0, 1)) {
		zc_pm_block_sleep();
	}
	/* The controller stopped advertising for this connection: offer the next slot */
	atomic_set(&s_adv_running, 0);
	k_work_submit(&adv_work);
	LOG_INF("phone connected (%d)", (int)atomic_get(&s_conn_count));
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	ARG_UNUSED(conn);
	if (atomic_dec(&s_conn_count) == 1 && atomic_cas(&s_sleep_held, 1, 0)) {
		zc_pm_unblock_sleep();
	}
	LOG_INF("phone disconnected, reason 0x%02x", reason);
}

static void recycled(void)
{
	k_work_submit(&adv_work);
}

BT_CONN_CB_DEFINE(bitchat_conn_cb) = {
	.connected = connected,
	.disconnected = disconnected,
	.recycled = recycled,
};

/* ========== API ========== */

void bitchat_ble_init(void (*on_event)(void))
{
	s_on_event = on_event;
}

void bitchat_ble_start(const char *name)
{
	if (IS_ENABLED(CONFIG_SETTINGS)) {
		settings_load();
	}

	/* Printable ASCII only: iOS blanks a name with other bytes */
	size_t w = 0;
	for (size_t r = 0; name != NULL && name[r] != '\0' && w < NAME_MAX; r++) {
		unsigned char c = (unsigned char)name[r];
		if (c >= 0x20 && c < 0x7F) {
			s_name[w++] = (char)c;
		}
	}
	if (w == 0) {
		strcpy(s_name, "Bitchat");
	} else {
		s_name[w] = '\0';
	}
	bt_set_name(s_name);

	s_ad[0].type = BT_DATA_FLAGS;
	s_ad[0].data_len = sizeof(s_flags);
	s_ad[0].data = &s_flags;
	s_ad[1].type = BT_DATA_UUID128_ALL;
	s_ad[1].data_len = sizeof(s_svc_uuid_ad);
	s_ad[1].data = s_svc_uuid_ad;
	s_sd[0].type = BT_DATA_NAME_COMPLETE;
	s_sd[0].data_len = (uint8_t)strlen(s_name);
	s_sd[0].data = (const uint8_t *)s_name;

	s_started = true;
	k_work_submit(&adv_work);
	LOG_INF("Bitchat BLE advertising as %s", s_name);
}

const uint8_t *bitchat_ble_peek(size_t *len)
{
	atomic_val_t head = atomic_get(&s_rx_head);
	if (head == atomic_get(&s_rx_tail)) {
		return NULL;
	}
	const struct rx_packet *slot = &s_rx_ring[((uint32_t)head) % RX_QUEUE_DEPTH];
	*len = slot->len;
	return slot->data;
}

void bitchat_ble_pop(void)
{
	atomic_inc(&s_rx_head);
}

bool bitchat_ble_take_subscribed(void)
{
	return atomic_cas(&s_subscribed, 1, 0);
}

void bitchat_ble_adv_check(void)
{
	if (s_started && !atomic_get(&s_adv_running) && atomic_get(&s_conn_count) < CONFIG_BT_MAX_CONN) {
		k_work_submit(&adv_work);
	}
}

uint8_t bitchat_ble_conn_count(void)
{
	return (uint8_t)atomic_get(&s_conn_count);
}

/*
 * SPDX-License-Identifier: MIT
 * Bitchat GATT service and advertising (peripheral only, open security).
 *
 * BLE callbacks only queue and signal; the bridge runs on the mesh thread.
 * Notifications leave from the system work queue, which never blocks on
 * ATT buffers.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <helpers/bitchat/BitchatBridge.h>

/* Largest packet a phone may write in one ATT write (MTU 517 - 3) */
#define BITCHAT_BLE_RX_MAX 514

/* on_event runs in BT or work-queue context: it may only signal the mesh thread */
void bitchat_ble_init(void (*on_event)(void));

/* After bt_enable(): load settings and start advertising under name */
void bitchat_ble_start(const char *name);

/* Mesh thread: the oldest packet a phone wrote, NULL when none; it stays
 * valid until bitchat_ble_pop() */
const uint8_t *bitchat_ble_peek(size_t *len);
void bitchat_ble_pop(void);

/* Mesh thread: true once after any phone subscribed */
bool bitchat_ble_take_subscribed(void);

/* Housekeeping: restart advertising if it stopped with a connection slot free */
void bitchat_ble_adv_check(void);

uint8_t bitchat_ble_conn_count(void);

class BitchatBLELink : public BitchatLink {
public:
	bool broadcast(const uint8_t *data, size_t len) override;
	bool hasSubscriber() override;
};

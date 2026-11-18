/*
 * SPDX-License-Identifier: MIT
 * The companion's side of the Bitchat bridge (BitchatMeshPort).
 */

#pragma once

#include "CompanionMesh.h"
#include <helpers/bitchat/BitchatBridge.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <string.h>

class CompanionBitchatPort : public BitchatMeshPort {
public:
	explicit CompanionBitchatPort(CompanionMesh &mesh) : _mesh(mesh) {}

	uint64_t uptimeMs() override { return (uint64_t)k_uptime_get(); }
	uint32_t rtcNow() override { return _mesh.getRTCClock()->getCurrentTime(); }
	void rtcSet(uint32_t secs) override
	{
		/* The wall clock only moves forward */
		if (secs > rtcNow()) {
			_mesh.getRTCClock()->setCurrentTime(secs);
		}
	}
	bool sendChannelText(mesh::GroupChannel &channel, uint32_t timestamp, const char *sender,
			     const char *text) override
	{
		return _mesh.sendGroupMessage(timestamp, channel, sender, text, (int)strlen(text));
	}
	uint32_t random(uint32_t max) override { return max ? sys_rand32_get() % max : 0; }

private:
	CompanionMesh &_mesh;
};

/***************************************************************************//**
 * @file
 * @brief Core application logic – BGM220 observer for the encrypted EH switch.
 *******************************************************************************
 * # License
 * <b>Copyright 2024 Silicon Laboratories Inc. www.silabs.com</b>
 *******************************************************************************
 *
 * SPDX-License-Identifier: Zlib
 *
 * The licensor of this software is Silicon Laboratories Inc.
 *
 * This software is provided 'as-is', without any express or implied
 * warranty. In no event will the authors be held liable for any damages
 * arising from the use of this software.
 *
 * Permission is granted to anyone to use this software for any purpose,
 * including commercial applications, and to alter it and redistribute it
 * freely, subject to the following restrictions:
 *
 * 1. The origin of this software must not be misrepresented; you must not
 *    claim that you wrote the original software. If you use this software
 *    in a product, an acknowledgment in the product documentation would be
 *    appreciated but is not required.
 * 2. Altered source versions must be plainly marked as such, and must not be
 *    misrepresented as being the original software.
 * 3. This notice may not be removed or altered from any source distribution.
 *
 *******************************************************************************
 * Modified: receives the AES-128-CCM encrypted advertisement of the kinetic
 * switch, prints it raw, verifies + decrypts it, rejects duplicates/replays
 * (random-ID history), and sets LED0 from the decrypted status.
 ******************************************************************************/
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "sl_bluetooth.h"
#include "sl_simple_led_instances.h"
#include "sl_sleeptimer.h"
#include "app_assert.h"
#include "app_log.h"

#include "psa/crypto.h"
#include "secret_key.h"          // my_key_bytes[16] – same key as the switch, NOT in git

// -----------------------------------------------------------------------------
//                              Macros
// -----------------------------------------------------------------------------

// NVM keys are in range from 0x4000 to 0x5FFF
#define KEY_NUM_STORED_SWITCH   0x4065

// --- Encrypted switch packet, offsets inside AdvData as delivered by the stack.
//     (= switch packet index minus 8: 2 header bytes + 6 AdvA bytes are not in AdvData)
//
//  [0..2]   02 01 06            flags
//  [3]      14                  manufacturer AD length (20)
//  [4]      FF                  AD type: manufacturer specific
//  [5..6]   FF 02               company ID           ┐ AAD (authenticated, not encrypted)
//  [7]      01                  packet version       ┘
//  [8..14]  7 bytes             random ID (nonce part + replay ID)
//  [15]     1 byte              encrypted status
//  [16..23] 8 bytes             tag
#define SW_ADV_LEN              24
#define SW_MFR_LEN_OFFSET       3
#define SW_MFR_AD_LENGTH        0x14
#define SW_MFR_TYPE_OFFSET      4
#define SW_COMPANY_OFFSET       5
#define SW_VERSION_OFFSET       7
#define SW_PACKET_VERSION       0x01

#define SW_AAD_OFFSET           5
#define SW_AAD_LENGTH           3
#define SW_RANDOM_ID_OFFSET     8
#define SW_RANDOM_ID_LENGTH     7
#define SW_CT_TAG_OFFSET        15
#define SW_PLAINTEXT_LENGTH     1
#define SW_TAG_LENGTH           8
#define SW_CT_TAG_LENGTH        (SW_PLAINTEXT_LENGTH + SW_TAG_LENGTH)   // 9
#define SW_ADDR_LENGTH          6
#define SW_NONCE_LENGTH         (SW_ADDR_LENGTH + SW_RANDOM_ID_LENGTH)  // 13

// Must be identical to the switch: AES-CCM with an 8-byte tag
#define ALG  PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, SW_TAG_LENGTH)

// How many recently accepted random IDs we remember (RAM only, lost on reset)
#define ID_HISTORY_SIZE         16

// -----------------------------------------------------------------------------
//                              Static variables
// -----------------------------------------------------------------------------

static uint8_t sw_state;                      // last accepted switch status (0/1)

// Names – still used to recognise the (unencrypted) "EH Sensor"
static uint8_t sw_name[] = "EH Switch";
static uint8_t se_name[] = "EH Sensor";

// Crypto
static psa_key_id_t key_id = 0;
static bool crypto_ready = false;

// Replay protection: ring buffer of recently accepted random IDs
static uint8_t id_history[ID_HISTORY_SIZE][SW_RANDOM_ID_LENGTH];
static uint8_t id_history_count = 0;          // how many entries are valid
static uint8_t id_history_next = 0;           // where the next ID is written

// -----------------------------------------------------------------------------
//                              Static function declarations
// -----------------------------------------------------------------------------

static void crypto_init(void);
static void scanner_legacy_advertisement_report_handle(sl_bt_msg_t *evt);
static bool is_switch_packet(const uint8_t *data, uint8_t len);
static void handle_switch_packet(const bd_addr *address, int8_t rssi,
                                 uint8_t channel,
                                 const uint8_t *data, uint8_t len);
static psa_status_t decrypt_switch_packet(const uint8_t *addr,
                                          const uint8_t *data,
                                          uint8_t *status_out);
static bool id_seen_before(const uint8_t *id);
static void remember_id(const uint8_t *id);
static void apply_switch_status(uint8_t status);
static void print_hex(const char *label, const uint8_t *data, uint8_t len);
static uint8_t find_name_in_advertisement(uint8_t *data, uint8_t len);

/**************************************************************************//**
 * Application Init.
 *****************************************************************************/
void app_init(void)
{
  app_log(
    "\r\n<<<< Bluetooth - SoC Energy Harvesting Application Observer (encrypted) >>>>\r\n");
  crypto_init();
}

/**************************************************************************//**
 * Application Process Action.
 *****************************************************************************/
void app_process_action(void)
{
}

/**************************************************************************//**
 * Bluetooth stack event handler.
 *****************************************************************************/
void sl_bt_on_event(sl_bt_msg_t *evt)
{
  sl_status_t sc;

  switch (SL_BT_MSG_ID(evt->header)) {
    case sl_bt_evt_system_boot_id:
      // Restore the last switch state
      sl_bt_nvm_load(KEY_NUM_STORED_SWITCH,
                     sizeof(sw_state),
                     NULL,
                     &sw_state);

      if (sw_state) {
        sl_led_turn_on(&sl_led_led0);
      } else {
        sl_led_turn_off(&sl_led_led0);
      }

      sc = sl_bt_scanner_set_parameters(sl_bt_scanner_scan_mode_passive,
                                        4,   // interval = 2.5 ms
                                        4);  // window   = 2.5 ms
      app_assert_status(sc);

      sc = sl_bt_scanner_start(sl_bt_scanner_scan_phy_1m,
                               sl_bt_scanner_discover_observation);
      app_assert_status(sc);
      app_log("\r\nStart scanning\r\n\r\n");
      break;

    case sl_bt_evt_scanner_legacy_advertisement_report_id:
      scanner_legacy_advertisement_report_handle(evt);
      break;

    default:
      break;
  }
}

/**************************************************************************//**
 * Crypto: start PSA and import the shared AES key (decrypt only).
 *****************************************************************************/
static void crypto_init(void)
{
  psa_status_t ps = psa_crypto_init();
  if (ps != PSA_SUCCESS) {
    app_log("psa_crypto_init failed: %d\r\n", (int)ps);
    return;
  }

  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);   // observer: decrypt only
  psa_set_key_algorithm(&attr, ALG);

  ps = psa_import_key(&attr, my_key_bytes, sizeof(my_key_bytes), &key_id);
  psa_reset_key_attributes(&attr);

  if (ps != PSA_SUCCESS) {
    app_log("psa_import_key failed: %d\r\n", (int)ps);
    return;
  }

  crypto_ready = true;
  app_log("Crypto ready, key imported\r\n");
}

/**************************************************************************//**
 * Called for every received legacy advertisement.
 *****************************************************************************/
static void scanner_legacy_advertisement_report_handle(sl_bt_msg_t *evt)
{
  sl_bt_evt_scanner_legacy_advertisement_report_t *resp =
    &evt->data.evt_scanner_legacy_advertisement_report;
  uint8_t *adv_data = resp->data.data;
  uint8_t adv_len   = resp->data.len;

  if (is_switch_packet(adv_data, adv_len)) {
    // Encrypted kinetic switch
    handle_switch_packet(&resp->address, resp->rssi, resp->channel,
                         adv_data, adv_len);
  } else if (find_name_in_advertisement(adv_data, adv_len) == 2) {
    // EH Sensor (unchanged, not encrypted)
    uint16_t se_data = ((uint16_t)adv_data[7] << 8) + adv_data[8];
    app_log("\r\n>>> [%lu] EH Sensor %02X:%02X:%02X:%02X:%02X:%02X, "
            "channel: %d, rssi: %d, storage voltage: %d mV\r\n",
            (unsigned long)sl_sleeptimer_get_tick_count(),
            resp->address.addr[5], resp->address.addr[4],
            resp->address.addr[3], resp->address.addr[2],
            resp->address.addr[1], resp->address.addr[0],
            resp->channel, resp->rssi, se_data);
  }
}

/**************************************************************************//**
 * Does this advertisement have the exact format of our encrypted switch?
 * (Only the readable parts are checked here – authenticity is checked by the tag.)
 *****************************************************************************/
static bool is_switch_packet(const uint8_t *data, uint8_t len)
{
  return (len == SW_ADV_LEN)
         && (data[SW_MFR_LEN_OFFSET] == SW_MFR_AD_LENGTH)
         && (data[SW_MFR_TYPE_OFFSET] == 0xFF)
         && (data[SW_COMPANY_OFFSET] == 0xFF)
         && (data[SW_COMPANY_OFFSET + 1] == 0x02)
         && (data[SW_VERSION_OFFSET] == SW_PACKET_VERSION);
}

/**************************************************************************//**
 * Print, verify/decrypt, replay-check and apply one switch packet.
 *****************************************************************************/
static void handle_switch_packet(const bd_addr *address, int8_t rssi,
                                 uint8_t channel,
                                 const uint8_t *data, uint8_t len)
{
  // 1. Show what was received (same view as the ESP32)
  app_log("\r\n>>> [%lu] Switch %02X:%02X:%02X:%02X:%02X:%02X, channel: %d, rssi: %d\r\n",
          (unsigned long)sl_sleeptimer_get_tick_count(),
          address->addr[5], address->addr[4], address->addr[3],
          address->addr[2], address->addr[1], address->addr[0],
          channel, rssi);
  print_hex("    raw adv data : ", data, len);
  print_hex("    random ID    : ", &data[SW_RANDOM_ID_OFFSET], SW_RANDOM_ID_LENGTH);
  print_hex("    ciphertext   : ", &data[SW_CT_TAG_OFFSET], SW_PLAINTEXT_LENGTH);
  print_hex("    tag          : ", &data[SW_CT_TAG_OFFSET + SW_PLAINTEXT_LENGTH],
            SW_TAG_LENGTH);

  if (!crypto_ready) {
    app_log("    crypto not ready -> ignored\r\n");
    return;
  }

  // 2. Verify the tag and decrypt the status byte
  uint8_t status = 0;
  psa_status_t ps = decrypt_switch_packet(address->addr, data, &status);
  if (ps != PSA_SUCCESS) {
    app_log("    DECRYPT FAILED (psa %d) -> forged/corrupted/wrong key, ignored\r\n",
            (int)ps);
    return;
  }
  app_log("    decrypt OK, tag valid, status = 0x%02X (%s)\r\n",
          status, status ? "held" : "released");

  // 3. Replay / duplicate check (only for authentic packets)
  if (id_seen_before(&data[SW_RANDOM_ID_OFFSET])) {
    app_log("    random ID already seen -> same burst or replay, ignored\r\n");
    return;
  }
  remember_id(&data[SW_RANDOM_ID_OFFSET]);

  // 4. New, authentic press -> act on it
  apply_switch_status(status);
}

/**************************************************************************//**
 * Rebuild nonce = sender address (6) + random ID (7), then AES-CCM decrypt.
 * Returns PSA_SUCCESS only if the tag is valid.
 *****************************************************************************/
static psa_status_t decrypt_switch_packet(const uint8_t *addr,
                                          const uint8_t *data,
                                          uint8_t *status_out)
{
  uint8_t nonce[SW_NONCE_LENGTH];
  memcpy(&nonce[0], addr, SW_ADDR_LENGTH);                    // addr[0] = lowest byte,
  memcpy(&nonce[SW_ADDR_LENGTH],                               // same order as on the switch
         &data[SW_RANDOM_ID_OFFSET], SW_RANDOM_ID_LENGTH);

  size_t out_len = 0;
  psa_status_t ps = psa_aead_decrypt(key_id, ALG,
                                     nonce, SW_NONCE_LENGTH,
                                     &data[SW_AAD_OFFSET], SW_AAD_LENGTH,
                                     &data[SW_CT_TAG_OFFSET], SW_CT_TAG_LENGTH,
                                     status_out, SW_PLAINTEXT_LENGTH,
                                     &out_len);

  if ((ps == PSA_SUCCESS) && (out_len != SW_PLAINTEXT_LENGTH)) {
    ps = PSA_ERROR_GENERIC_ERROR;
  }
  return ps;
}

/**************************************************************************//**
 * Replay history (RAM ring buffer).
 *****************************************************************************/
static bool id_seen_before(const uint8_t *id)
{
  for (uint8_t i = 0; i < id_history_count; i++) {
    if (memcmp(id_history[i], id, SW_RANDOM_ID_LENGTH) == 0) {
      return true;
    }
  }
  return false;
}

static void remember_id(const uint8_t *id)
{
  memcpy(id_history[id_history_next], id, SW_RANDOM_ID_LENGTH);
  id_history_next = (id_history_next + 1) % ID_HISTORY_SIZE;   // overwrite oldest when full
  if (id_history_count < ID_HISTORY_SIZE) {
    id_history_count++;
  }
}

/**************************************************************************//**
 * LED0 follows the decrypted status; state is stored in NVM only when it changes.
 *****************************************************************************/
static void apply_switch_status(uint8_t status)
{
  uint8_t new_state = (status != 0) ? 1 : 0;

  if (new_state) {
    sl_led_turn_on(&sl_led_led0);
  } else {
    sl_led_turn_off(&sl_led_led0);
  }

  if (new_state != sw_state) {
    sw_state = new_state;
    sl_status_t sc = sl_bt_nvm_save(KEY_NUM_STORED_SWITCH,
                                    sizeof(sw_state),
                                    (const uint8_t *)&sw_state);
    app_assert_status(sc);
  }

  app_log("    ACCEPTED -> LED %s\r\n", sw_state ? "ON" : "OFF");
  app_log("---------------------------------\r\n");
}

/**************************************************************************//**
 * Print a label followed by bytes as hex.
 *****************************************************************************/
static void print_hex(const char *label, const uint8_t *data, uint8_t len)
{
  app_log("%s", label);
  for (uint8_t i = 0; i < len; i++) {
    app_log_append("%02x", data[i]);
  }
  app_log_append("\r\n");
}

/***************************************************************************//**
 * Parse advertisements looking for a (shortened/complete) local name.
 * @return 0 – nothing found, 1 – "EH Switch", 2 – "EH Sensor"
 ******************************************************************************/
static uint8_t find_name_in_advertisement(uint8_t *data, uint8_t len)
{
  uint8_t ad_field_length;
  uint8_t ad_field_type;
  uint8_t i = 0;

  while (i < len) {
    ad_field_length = data[i];
    if ((ad_field_length == 0) || ((i + ad_field_length) >= len)) {
      break;                                 // malformed / end of data – stop safely
    }
    ad_field_type = data[i + 1];
    if ((ad_field_type == 0x08) || (ad_field_type == 0x09)) {
      if (memcmp(&data[i + 2], sw_name, (ad_field_length - 1)) == 0) {
        return 1;
      } else if (memcmp(&data[i + 2], se_name, (ad_field_length - 1)) == 0) {
        return 2;
      }
    }
    i = i + ad_field_length + 1;
  }
  return 0;
}

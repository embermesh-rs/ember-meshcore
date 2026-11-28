// Host stand-ins for the Zephyr surface ZephCore's CommonCLI needs (P3 CLI oracle only).
#pragma once
#ifndef IS_ENABLED
#define IS_ENABLED(value) (value)
#endif
/* Board model for the CLI oracle: XIAO nRF52840 (SX1262), no display, no Wi-Fi. */
#define CONFIG_SOC_SERIES_NRF52 1
#define CONFIG_SOC_FAMILY_NORDIC_NRF 1
#define CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC 300
#define CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC 172800
#define CONFIG_ZEPHCORE_AUTO_SHUTDOWN_MILLIVOLTS 3200
#define DT_ALIAS(x) MCX_ALIAS_##x
#define DT_NODE_EXISTS(n) n
#define DT_NODE_HAS_PROP(n, p) n
#define MCX_ALIAS_lora_tx_led 1
#define MCX_ALIAS_lora_tx_pwm_led 0
#define MCX_ALIAS_led0 1
#define MCX_ALIAS_led1 0

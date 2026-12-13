# Project Black Boxx — LOKMAT APPLLP 5 MAX (C17S / WP_C17S_PIX_TFT_D4)
LOCAL_DIR := $(GET_LOCAL_DIR)
TARGET := lokmat_c17s
MODULES += app/mt_boot \
           dev/lcm

# Storage & GPT
MTK_EMMC_SUPPORT = yes
MTK_MMC_COMBO_DRV = yes
MTK_EMMC_SUPPORT_OTP = no
MTK_SMI_SUPPORT = yes
DEFINES += MTK_NEW_COMBO_EMMC_SUPPORT
DEFINES += MTK_GPT_SCHEME_SUPPORT

# Power, MT6357 + MT6370 Charger & Backlight:
# - DT-driven (lk_main_dtb + c17s.dtbo): lk_charger limits, bat_gm30 fuel gauge,
#   mt6370_pmu_dts/bled backlight, subpmic_pmu I2C bus (I2C5).
# - Compiled LK-stage driver defaults (matched to factory /proc/pl_lk L1223-L1375):
#   mt6370_pmu_charger.c (mivr=4500mV, aicr=500mA, cv=4350mV, ichg=500mA, wdt=1,
#   ilim=0, jeita=0), mt_battery.h (NTC10 16.9k pullup @ 1.8V), mtk_battery.h (3450mV).
MTK_KERNEL_POWER_OFF_CHARGING = yes
MTK_CHARGER_NEW_ARCH := yes
MTK_PUMP_EXPRESS_PLUS_SUPPORT := yes
MTK_MT6370_PMU_CHARGER_SUPPORT := yes
MTK_MT6370_PMU_BLED_SUPPORT := yes
MTK_CHARGER_INTERFACE := yes
DEFINES += MTK_MT6370_PMU

# Display: ST7701S 480x640 MIPI DSI Video Mode (rectangular panel, rotation 0)
MTK_LCM_PHYSICAL_ROTATION = 0
LCM_WIDTH := 480
LCM_HEIGHT := 640
CUSTOM_LK_LCM="lk_st7701S_V3_480X640_dsi_vdo"
BOOT_LOGO := wvga

# Verified Boot / AVB 2.0 & Persistent-Write Safety (permanently unlocked research platform)
MTK_SECURITY_SW_SUPPORT = yes
MTK_VERIFIED_BOOT_SUPPORT = yes
MTK_SEC_FASTBOOT_UNLOCK_SUPPORT = yes
MTK_SECURITY_ANTI_ROLLBACK := no
MTK_OTP_FRAMEWORK_V2 := no
MTK_EFUSE_WRITER_SUPPORT = no
MTK_ULTRA_FLASH := no
DEFINES += PROJECT_BLACK_BOXX_READONLY_PERSIST
DEFINES += PROJECT_BLACK_BOXX_DISABLE_RELOCK

# Coprocessors, ATF SMC & Modem
SPM_FW_USE_PARTITION = yes
MTK_TINYSYS_SCP_SUPPORT = yes
MTK_TINYSYS_SSPM_SUPPORT = yes
MTK_PROTOCOL1_RAT_CONFIG = Lf/Lt/W/T/G
MTK_GOOGLE_TRUSTY_SUPPORT = no
MTK_SMC_ID_MGMT = yes
MTK_LK_ENABLE_DCM = yes
MTK_MT22_MODE := H1

# Device Identity & Pre-Kernel Observability
CUSTOM_LK_USB_UNIQUE_SERIAL = no
DEFINES += SERIAL_NUM_FROM_BARCODE
DEFINES += FASTBOOT_DUMP_LOG
DEFINES += WITH_DEBUG_UART=1
DEVELOP_STAGE = SB
DEBUG := 2

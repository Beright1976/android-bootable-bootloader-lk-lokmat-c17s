/*
 * LOKMAT APPLLP 5 MAX (C17S) — ST7701S 480x640 MIPI DSI Video Mode LCM Driver
 *
 * Ported directly from the hardware-verified C17S clean kernel driver
 * (android_kernel_lokmat_mt6765/drivers/misc/mediatek/lcm/lk_st7701S_V3_480X640_dsi)
 * and byte-verified against factory lk.bin DSI init tables and /proc/pl_lk timings.
 */

#ifdef BUILD_LK
#include <string.h>
#include <platform/mt_gpio.h>
#else
#include <linux/string.h>
#include <linux/kernel.h>
#endif

#include "lcm_drv.h"

#define FRAME_WIDTH  (480)
#define FRAME_HEIGHT (640)

#define REGFLAG_DELAY        0xFEFE
#define REGFLAG_END_OF_TABLE 0xFFFF

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif

static LCM_UTIL_FUNCS lcm_util = {0};

#define SET_RESET_PIN(v) (lcm_util.set_reset_pin((v)))
#define MDELAY(n)        (lcm_util.mdelay(n))

#define dsi_set_cmdq_V2(cmd, count, ppara, force_update) \
	lcm_util.dsi_set_cmdq_V2(cmd, count, ppara, force_update)

struct LCM_setting_table {
	unsigned int cmd;
	unsigned int count;
	unsigned char para_list[32];
};

static struct LCM_setting_table lcm_initialization_setting[] = {
	{0xff, 5, {0x77, 0x01, 0x00, 0x00, 0x13}},
	{0xef, 1, {0x08}},
	{0xff, 5, {0x77, 0x01, 0x00, 0x00, 0x10}},
	{0xc0, 2, {0x4f, 0x00}},
	{0xc1, 2, {0x10, 0x0c}},
	{0xc2, 2, {0x07, 0x14}},
	{0xcc, 1, {0x10}},
	{0xb0, 16, {0x00, 0x0b, 0x13, 0x0d, 0x10, 0x07, 0x02, 0x08,
		    0x07, 0x1f, 0x04, 0x11, 0x0f, 0x28, 0x2f, 0x1f}},
	{0xb1, 16, {0x00, 0x0c, 0x13, 0x0c, 0x10, 0x05, 0x02, 0x08,
		    0x08, 0x1e, 0x05, 0x13, 0x11, 0x27, 0x30, 0x1f}},
	{0xff, 5, {0x77, 0x01, 0x00, 0x00, 0x11}},
	{0xb0, 1, {0x4d}},
	{0xb1, 1, {0x4d}},
	{0xb2, 1, {0x87}},
	{0xb3, 1, {0x80}},
	{0xb5, 1, {0x45}},
	{0xb7, 1, {0x85}},
	{0xb8, 1, {0x20}},
	{0xc0, 1, {0x09}},
	{0xc1, 1, {0x78}},
	{0xc2, 1, {0x78}},
	{0xd0, 1, {0x88}},
	{0xe0, 3, {0x00, 0x00, 0x02}},
	{0xe1, 11, {0x04, 0xb0, 0x06, 0xb0, 0x05, 0xb0, 0x07, 0xb0,
		    0x00, 0x44, 0x44}},
	{0xe2, 12, {0x20, 0x20, 0x44, 0x44, 0x96, 0xa0, 0x00, 0x00,
		    0x96, 0xa0, 0x00, 0x00}},
	{0xe3, 4, {0x00, 0x00, 0x22, 0x22}},
	{0xe4, 2, {0x44, 0x44}},
	{0xe5, 16, {0x0c, 0x90, 0xb0, 0xa0, 0x0e, 0x92, 0xb0, 0xa0,
		    0x08, 0x8c, 0xb0, 0xa0, 0x0a, 0x8e, 0xb0, 0xa0}},
	{0xe6, 4, {0x00, 0x00, 0x22, 0x22}},
	{0xe7, 2, {0x44, 0x44}},
	{0xe8, 16, {0x0d, 0x91, 0xb0, 0xa0, 0x0f, 0x93, 0xb0, 0xa0,
		    0x09, 0x8d, 0xb0, 0xa0, 0x0b, 0x8f, 0xb0, 0xa0}},
	{0xe9, 2, {0x36, 0x00}},
	{0xeb, 7, {0x00, 0x00, 0xe4, 0xe4, 0x44, 0x88, 0x40}},
	{0xed, 16, {0xc1, 0xa2, 0xbf, 0x0f, 0x67, 0x45, 0xff, 0xff,
		    0xff, 0xff, 0x54, 0x76, 0xf0, 0xfb, 0x2a, 0x1c}},
	{0xef, 6, {0x10, 0x0d, 0x04, 0x08, 0x3f, 0x1f}},
	{0xff, 5, {0x77, 0x01, 0x00, 0x00, 0x13}},
	{0xe8, 2, {0x00, 0x0e}},
	{0xff, 5, {0x77, 0x01, 0x00, 0x00, 0x13}},
	{0xe8, 2, {0x00, 0x0c}},
	{0xe8, 2, {0x00, 0x00}},
	{0xff, 5, {0x77, 0x01, 0x00, 0x00, 0x00}},
	{0x11, 0, {}},
	{REGFLAG_DELAY, 120, {}},
	{0x29, 1, {0x00}},
	{REGFLAG_DELAY, 120, {}},
	{REGFLAG_END_OF_TABLE, 0x00, {}},
};

static struct LCM_setting_table lcm_deep_sleep_mode_in_setting[] = {
	{0x28, 0, {}},
	{REGFLAG_DELAY, 10, {}},
	{0x10, 0, {}},
	{REGFLAG_DELAY, 120, {}},
	{REGFLAG_END_OF_TABLE, 0x00, {}},
};

static struct LCM_setting_table lcm_sleep_out_setting[] = {
	{0x11, 0, {}},
	{REGFLAG_DELAY, 120, {}},
	{0x29, 0, {}},
	{REGFLAG_END_OF_TABLE, 0x00, {}},
};

static void push_table(struct LCM_setting_table *table, unsigned int count,
		       unsigned char force_update)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		unsigned int cmd = table[i].cmd;

		switch (cmd) {
		case REGFLAG_DELAY:
			MDELAY(table[i].count);
			break;
		case REGFLAG_END_OF_TABLE:
			return;
		default:
			dsi_set_cmdq_V2(cmd, table[i].count,
					table[i].para_list, force_update);
			break;
		}
	}
}

static void lcm_set_util_funcs(const LCM_UTIL_FUNCS *util)
{
	memcpy(&lcm_util, util, sizeof(LCM_UTIL_FUNCS));
}

static void lcm_get_params(LCM_PARAMS *params)
{
	memset(params, 0, sizeof(LCM_PARAMS));

	params->type = LCM_TYPE_DSI;
	params->width = FRAME_WIDTH;
	params->height = FRAME_HEIGHT;

	params->dbi.te_mode = LCM_DBI_TE_MODE_VSYNC_ONLY;
	params->dbi.te_edge_polarity = LCM_POLARITY_RISING;

	params->dsi.mode = BURST_VDO_MODE;
	params->dsi.LANE_NUM = LCM_ONE_LANE;

	params->dsi.data_format.color_order = LCM_COLOR_ORDER_RGB;
	params->dsi.data_format.trans_seq = LCM_DSI_TRANS_SEQ_MSB_FIRST;
	params->dsi.data_format.padding = LCM_DSI_PADDING_ON_LSB;
	params->dsi.data_format.format = LCM_DSI_FORMAT_RGB888;

	params->dsi.intermediat_buffer_num = 0;
	params->dsi.PS = LCM_PACKED_PS_24BIT_RGB888;
	params->dsi.word_count = FRAME_HEIGHT * 3;
	params->dsi.packet_size = 256;

	params->dsi.vertical_sync_active = 4;
	params->dsi.vertical_backporch = 20;
	params->dsi.vertical_frontporch = 20;
	params->dsi.vertical_active_line = FRAME_HEIGHT;

	params->dsi.horizontal_sync_active = 5;
	params->dsi.horizontal_backporch = 30;
	params->dsi.horizontal_frontporch = 30;
	params->dsi.horizontal_active_pixel = FRAME_WIDTH;

	params->dsi.PLL_CLOCK = 320;
	params->dsi.ssc_disable = 1;
}

static void lcm_init(void)
{
	SET_RESET_PIN(1);
	SET_RESET_PIN(0);
	MDELAY(10);
	SET_RESET_PIN(1);
	MDELAY(120);

	push_table(lcm_initialization_setting,
		   ARRAY_SIZE(lcm_initialization_setting), 1);
}

static void lcm_suspend(void)
{
	push_table(lcm_deep_sleep_mode_in_setting,
		   ARRAY_SIZE(lcm_deep_sleep_mode_in_setting), 1);
}

static void lcm_resume(void)
{
	push_table(lcm_sleep_out_setting,
		   ARRAY_SIZE(lcm_sleep_out_setting), 1);
}

LCM_DRIVER lk_st7701S_V3_480X640_dsi_vdo_lcm_drv = {
	.name = "lk_st7701S_V3_480X640_dsi_vdo",
	.set_util_funcs = lcm_set_util_funcs,
	.get_params = lcm_get_params,
	.init = lcm_init,
	.suspend = lcm_suspend,
	.resume = lcm_resume,
};

/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Screen page numbers and object names for wifi_measure_ui.
 *
 * >>> EDIT THIS FILE to match the objnames / page numbers you drew in the TJC
 *     editor. The defaults below match the designed 320x480 portrait layout.
 *
 * List rows use a per-row index 0..(SS_ROWS_PER_PAGE-1). The objnames are built
 * at runtime as "t0".."t6" (SSID), "r0".."r6" (RSSI), "s0".."s6" (channel)
 * (see wifi_measure_ui.c). If your screen uses a different naming, change the
 * format strings SSFMT_LIST_SSID / SSFMT_LIST_RSSI / SSFMT_LIST_CH below.
 */
#pragma once

/* page indexes */
#define SS_PAGE_HOME       0
#define SS_PAGE_LIST       1
#define SS_PAGE_RUNNING    2
#define SS_PAGE_DETAIL     3
#define SS_PAGE_PASSWORD   4
#define SS_PAGE_CLAW       6

#define SS_ROWS_PER_PAGE   7
#define UI_MAX_APS         32

/* list-row objname format strings (row index substituted at runtime) */
#define SSFMT_LIST_SSID    "t%d"
#define SSFMT_LIST_RSSI    "r%d"
#define SSFMT_LIST_CH      "s%d"      /* per-row channel (was score) */

/* page0 home */
#define OBJ_HOME_STATUS    "t_status"

/* page1 list */
#define OBJ_LIST_PAGE      "t_page"

/* page2 running */
#define OBJ_RUN_PHASE      "t_phase"
#define OBJ_RUN_PROGRESS   "j_prog"   /* .val 0..100 */
#define OBJ_RUN_TARGET     "t_ssid"

/* page3 detail */
#define OBJ_DET_SSID       "t_ssid"
#define OBJ_DET_RSSI       "t_rssi"
#define OBJ_DET_CHANNEL    "t_channel"
#define OBJ_DET_SCORE      "t_score"
#define OBJ_DET_CONG_SCR   "t_net"
#define OBJ_DET_SNIFF_SCR  "t_sniff"
#define OBJ_DET_STA_SCR    "t_sta"
#define OBJ_DET_ADVICE     "t_advice"  /* advice text, rule TBD */

/* page4 password */
#define OBJ_PWD_FIELD      "t_pwd"
#define OBJ_PWD_SSID       "t_ssid"
#define OBJ_PWD_AUTH       "t_auth"

/* page5 claw/agent chat */
#define OBJ_CLAW_INPUT     "t_input"
#define OBJ_CLAW_REPLY     "t_reply"

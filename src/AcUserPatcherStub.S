/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Trampoline stub overwritten at boot by A64CorePkg's EnableUserPatchHook
 * quirk with an unconditional PC-relative branch (`b cs_validate_page`).
 */

  .text
  .globl _ac_user_patcher_orig_cs_validate_page
  .p2align 2
_ac_user_patcher_orig_cs_validate_page:
  ret

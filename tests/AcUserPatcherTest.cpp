/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "AcUserPatcherEngine.hpp"

using namespace AcUserPatcherCore;

static void
writeLe32 (uint8_t *buf, uint32_t val)
{
  buf[0] = (uint8_t)(val & 0xFFU);
  buf[1] = (uint8_t)((val >> 8) & 0xFFU);
  buf[2] = (uint8_t)((val >> 16) & 0xFFU);
  buf[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static void
testMaskedArm64PatchAndReplaceMask ()
{
  RuleSet rules;

  // Synthetic 4-instruction sequence:
  //   0: mov w0, #0x1234  (exact match -> replaced with mov w0, #0)
  //   1: bl  <any>        (masked imm26 -> preserved via replaceMask=0)
  //   2: cbnz x21, <any>  (masked imm19+rt -> replaced with nop)
  //   3: mov w9, #1       (any Rd -> replaced with mov w9, #0 preserving Rd)
  uint8_t find[16];
  uint8_t mask[16];
  uint8_t repl[16];
  uint8_t rmask[16];

  writeLe32 (find + 0, 0x52824680U);
  writeLe32 (mask + 0, 0xFFFFFFFFU);
  writeLe32 (repl + 0, 0x52800000U);
  writeLe32 (rmask + 0, 0xFFFFFFFFU);

  writeLe32 (find + 4, 0x94000000U);
  writeLe32 (mask + 4, 0xFC000000U);
  writeLe32 (repl + 4, 0x00000000U);
  writeLe32 (rmask + 4, 0x00000000U);

  writeLe32 (find + 8, 0xB5000000U);
  writeLe32 (mask + 8, 0xFF000000U);
  writeLe32 (repl + 8, 0xD503201FU);
  writeLe32 (rmask + 8, 0xFFFFFFFFU);

  writeLe32 (find + 12, 0x52800020U);
  writeLe32 (mask + 12, 0xFFFFFFE0U);
  writeLe32 (repl + 12, 0x52800000U);
  writeLe32 (rmask + 12, 0xFFFFFFE0U);

  assert (rules.addRule ("synthetic_cache", find, mask, repl, rmask, sizeof (find), 1U));
  assert (rules.count () == 1U);
  assert (!rules.hasMatchingRule ("other_binary"));
  assert (rules.hasMatchingRule ("synthetic_cache.01"));

  uint8_t page[kPageSize];
  memset (page, 0xCC, sizeof (page));

  const uint32_t off = 0x1200U;
  writeLe32 (page + off + 0, 0x52824680U);
  writeLe32 (page + off + 4, 0x95123456U);
  writeLe32 (page + off + 8, 0xB5000275U);
  writeLe32 (page + off + 12, 0x52800029U); // mov w9, #1

  // Non-matching target must leave page untouched.
  PagePatchResult r0 = rules.applyToPage ("unrelated_app", page, sizeof (page));
  assert (r0.hitCount == 0U);
  assert (readLe32 (page + off + 0) == 0x52824680U);

  // Prefix match must apply patch, preserve BL and Rd=w9.
  PagePatchResult r1 = rules.applyToPage ("synthetic_cache.01", page, sizeof (page));
  assert (r1.hitCount == 1U);
  assert (r1.hits[0].ruleIndex == 0U);
  assert (r1.hits[0].pageOffset == off);
  assert (r1.dirtyStart == off);
  assert (r1.dirtyEnd == off + 16U);

  assert (readLe32 (page + off + 0) == 0x52800000U);
  assert (readLe32 (page + off + 4) == 0x95123456U);  // BL preserved!
  assert (readLe32 (page + off + 8) == 0xD503201FU);  // NOP
  assert (readLe32 (page + off + 12) == 0x52800009U); // mov w9, #0 (Rd=9 preserved!)

  // maxCount == 1 reached: further pages must not be scanned or patched.
  assert (!rules.hasMatchingRule ("synthetic_cache.02"));
  writeLe32 (page + off + 0, 0x52824680U);
  PagePatchResult r2 = rules.applyToPage ("synthetic_cache.02", page, sizeof (page));
  assert (r2.hitCount == 0U);
  assert (readLe32 (page + off + 0) == 0x52824680U);
}

static void
testWildcardAndUnalignedAndValidation ()
{
  RuleSet rules;

  const uint8_t find[3] = {0xAAU, 0xBBU, 0xCCU};
  const uint8_t repl[3] = {0x11U, 0x22U, 0x33U};

  // Invalid inputs rejected.
  assert (!rules.addRule (nullptr, find, nullptr, repl, nullptr, 3U, 0U));
  assert (!rules.addRule ("", find, nullptr, repl, nullptr, 3U, 0U));
  assert (!rules.addRule ("*", find, nullptr, repl, nullptr, 0U, 0U));
  assert (!rules.addRule ("*", find, nullptr, repl, nullptr, kMaxPatternLen + 1U, 0U));

  assert (rules.addRule ("*", find, nullptr, repl, nullptr, 3U, 0U));
  assert (rules.hasMatchingRule ("any_process"));

  uint8_t page[64];
  memset (page, 0x00, sizeof (page));
  page[5]  = 0xAAU;
  page[6]  = 0xBBU;
  page[7]  = 0xCCU;
  page[61] = 0xAAU;
  page[62] = 0xBBU;
  page[63] = 0xCCU;

  PagePatchResult res = rules.applyToPage ("any_process", page, sizeof (page));
  assert (res.hitCount == 2U);
  assert (res.dirtyStart == 5U);
  assert (res.dirtyEnd == 64U);
  assert (page[5] == 0x11U && page[6] == 0x22U && page[7] == 0x33U);
  assert (page[61] == 0x11U && page[62] == 0x22U && page[63] == 0x33U);
}

int
main ()
{
  testMaskedArm64PatchAndReplaceMask ();
  testWildcardAndUnalignedAndValidation ();
  printf ("AcUserPatcherTest: PASS\n");
  return 0;
}

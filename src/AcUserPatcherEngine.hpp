/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef AC_USER_PATCHER_ENGINE_HPP
#define AC_USER_PATCHER_ENGINE_HPP

#include <stddef.h>
#include <stdint.h>

namespace AcUserPatcherCore {

constexpr uint32_t kMaxRules      = 16U;
constexpr uint32_t kMaxPatternLen = 128U;
constexpr uint32_t kMaxTargetLen  = 64U;
constexpr uint32_t kPageSize      = 0x4000U;

struct PatchRule {
  char              target[kMaxTargetLen];
  uint32_t          targetLen;
  uint8_t           find[kMaxPatternLen];
  uint8_t           mask[kMaxPatternLen];
  uint8_t           replace[kMaxPatternLen];
  uint8_t           replaceMask[kMaxPatternLen];
  uint32_t          length;
  uint32_t          maxCount;
  uint32_t          firstWordFind;
  uint32_t          firstWordMask;
  bool              wordAligned;
  bool              matchAllTargets;
  volatile uint32_t appliedCount;
};

struct PagePatchHit {
  uint32_t ruleIndex;
  uint32_t pageOffset;
  uint32_t length;
};

struct PagePatchResult {
  uint32_t     hitCount;
  uint32_t     dirtyStart;
  uint32_t     dirtyEnd;
  PagePatchHit hits[kMaxRules];
};

static inline uint32_t
readLe32 (const uint8_t *buf)
{
  return (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
}

class RuleSet {
public:
  void reset ()
  {
    mCount = 0U;
  }

  uint32_t count () const
  {
    return mCount;
  }

  const PatchRule *ruleAt (uint32_t idx) const
  {
    return (idx < mCount) ? &mRules[idx] : nullptr;
  }

  bool addRule (const char *target, const uint8_t *find, const uint8_t *mask, const uint8_t *replace,
                const uint8_t *replaceMask, uint32_t length, uint32_t maxCount)
  {
    if ((mCount >= kMaxRules) || (target == nullptr) || (target[0] == '\0') || (find == nullptr) ||
        (replace == nullptr) || (length == 0U) || (length > kMaxPatternLen)) {
      return false;
    }

    uint32_t tLen = 0U;
    while ((target[tLen] != '\0') && (tLen < (kMaxTargetLen - 1U))) {
      tLen++;
    }
    if (target[tLen] != '\0') {
      return false;
    }

    PatchRule &r = mRules[mCount];
    for (uint32_t i = 0U; i < tLen; i++) {
      r.target[i] = target[i];
    }
    r.target[tLen]    = '\0';
    r.targetLen       = tLen;
    r.matchAllTargets = (tLen == 1U) && (target[0] == '*');
    r.length          = length;
    r.maxCount        = maxCount;
    r.appliedCount    = 0U;
    r.wordAligned     = ((length & 3U) == 0U) && (length >= 4U);

    for (uint32_t i = 0U; i < length; i++) {
      uint8_t m        = (mask != nullptr) ? mask[i] : 0xFFU;
      uint8_t rm       = (replaceMask != nullptr) ? replaceMask[i] : 0xFFU;
      r.find[i]        = (uint8_t)(find[i] & m);
      r.mask[i]        = m;
      r.replace[i]     = (uint8_t)(replace[i] & rm);
      r.replaceMask[i] = rm;
    }

    if (r.wordAligned) {
      r.firstWordFind = readLe32 (r.find);
      r.firstWordMask = readLe32 (r.mask);
    } else {
      r.firstWordFind = 0U;
      r.firstWordMask = 0U;
    }

    mCount++;
    return true;
  }

  static bool targetMatches (const PatchRule &rule, const char *vnodeName)
  {
    if (vnodeName == nullptr) {
      return false;
    }
    if (rule.matchAllTargets) {
      return true;
    }
    for (uint32_t i = 0U; i < rule.targetLen; i++) {
      if (vnodeName[i] != rule.target[i]) {
        return false;
      }
    }
    return true;
  }

  bool hasMatchingRule (const char *vnodeName) const
  {
    if ((mCount == 0U) || (vnodeName == nullptr)) {
      return false;
    }
    for (uint32_t i = 0U; i < mCount; i++) {
      const PatchRule &r = mRules[i];
      if ((r.maxCount != 0U) && (__atomic_load_n (&r.appliedCount, __ATOMIC_RELAXED) >= r.maxCount)) {
        continue;
      }
      if (targetMatches (r, vnodeName)) {
        return true;
      }
    }
    return false;
  }

  PagePatchResult applyToPage (const char *vnodeName, uint8_t *page, uint32_t pageSize)
  {
    PagePatchResult res{};
    res.dirtyStart = pageSize;
    res.dirtyEnd   = 0U;

    if ((page == nullptr) || (pageSize == 0U) || (vnodeName == nullptr)) {
      return res;
    }

    for (uint32_t rIdx = 0U; rIdx < mCount; rIdx++) {
      PatchRule &r = mRules[rIdx];
      if (!targetMatches (r, vnodeName)) {
        continue;
      }
      if (r.length > pageSize) {
        continue;
      }
      if ((r.maxCount != 0U) && (__atomic_load_n (&r.appliedCount, __ATOMIC_RELAXED) >= r.maxCount)) {
        continue;
      }

      const uint32_t step   = r.wordAligned ? 4U : 1U;
      const uint32_t maxOff = pageSize - r.length;

      for (uint32_t off = 0U; off <= maxOff; off += step) {
        if (r.wordAligned) {
          if ((readLe32 (page + off) & r.firstWordMask) != r.firstWordFind) {
            continue;
          }
        }

        bool match = true;
        for (uint32_t j = r.wordAligned ? 4U : 0U; j < r.length; j++) {
          if ((uint8_t)(page[off + j] & r.mask[j]) != r.find[j]) {
            match = false;
            break;
          }
        }
        if (!match) {
          continue;
        }

        if (r.maxCount != 0U) {
          uint32_t prev    = __atomic_load_n (&r.appliedCount, __ATOMIC_RELAXED);
          bool     claimed = false;
          while (prev < r.maxCount) {
            if (__atomic_compare_exchange_n (&r.appliedCount, &prev, prev + 1U, false, __ATOMIC_RELAXED,
                                             __ATOMIC_RELAXED)) {
              claimed = true;
              break;
            }
          }
          if (!claimed) {
            break;
          }
        } else {
          __atomic_fetch_add (&r.appliedCount, 1U, __ATOMIC_RELAXED);
        }

        for (uint32_t j = 0U; j < r.length; j++) {
          uint8_t rm = r.replaceMask[j];
          if (rm != 0U) {
            page[off + j] = (uint8_t)((page[off + j] & (uint8_t)~rm) | r.replace[j]);
          }
        }

        if (off < res.dirtyStart) {
          res.dirtyStart = off;
        }
        if ((off + r.length) > res.dirtyEnd) {
          res.dirtyEnd = off + r.length;
        }

        if (res.hitCount < kMaxRules) {
          res.hits[res.hitCount].ruleIndex  = rIdx;
          res.hits[res.hitCount].pageOffset = off;
          res.hits[res.hitCount].length     = r.length;
          res.hitCount++;
        }

        if ((r.maxCount != 0U) && (__atomic_load_n (&r.appliedCount, __ATOMIC_RELAXED) >= r.maxCount)) {
          break;
        }
      }
    }

    return res;
  }

private:
  PatchRule mRules[kMaxRules]{};
  uint32_t  mCount{0U};
};

} // namespace AcUserPatcherCore

#endif // AC_USER_PATCHER_ENGINE_HPP

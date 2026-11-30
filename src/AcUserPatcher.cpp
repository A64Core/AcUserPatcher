/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/OSAtomic.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <sys/vnode.h>

#include "AcUserPatcherEngine.hpp"

extern "C" {

extern uint64_t ac_user_patcher_orig_cs_validate_page (vnode_t vp, void *pager, uint64_t offset, const void *data,
                                                       int *validated_p, int *tainted_p, int *nx_p);

extern const char *vnode_getname (vnode_t vp);
extern void        vnode_putname (const char *name);

kern_return_t AcUserPatcherKmodStart (kmod_info_t *ki, void *data);
kern_return_t AcUserPatcherKmodStop (kmod_info_t *ki, void *data);

} // extern "C"

namespace {

AcUserPatcherCore::RuleSet gRuleSet;
volatile uint32_t          gPatcherActive = 0U;

static void
syncCodeRange (uintptr_t start, size_t len)
{
  const uintptr_t lineSize = 64U;
  uintptr_t       addr     = start & ~(lineSize - 1U);
  uintptr_t       end      = start + len;

  for (uintptr_t p = addr; p < end; p += lineSize) {
    __asm__ volatile ("dc cvau, %0" : : "r"(p) : "memory");
  }
  __asm__ volatile ("dsb ish" : : : "memory");

  for (uintptr_t p = addr; p < end; p += lineSize) {
    __asm__ volatile ("ic ivau, %0" : : "r"(p) : "memory");
  }
  __asm__ volatile ("dsb ish\n isb" : : : "memory");
}

static bool
readPropString (IOService *provider, const char *key, char *out, size_t outCap)
{
  OSObject *obj = provider->getProperty (key);
  if (obj == nullptr) {
    return false;
  }

  if (OSString *str = OSDynamicCast (OSString, obj)) {
    const char *src = str->getCStringNoCopy ();
    if (src == nullptr) {
      return false;
    }
    size_t i = 0U;
    while ((src[i] != '\0') && ((i + 1U) < outCap)) {
      out[i] = src[i];
      i++;
    }
    out[i] = '\0';
    return (i > 0U) && (src[i] == '\0');
  }

  if (OSData *data = OSDynamicCast (OSData, obj)) {
    uint32_t    len = data->getLength ();
    const char *src = static_cast<const char *> (data->getBytesNoCopy ());
    if ((src == nullptr) || (len == 0U)) {
      return false;
    }
    while ((len > 0U) && (src[len - 1U] == '\0')) {
      len--;
    }
    if ((len == 0U) || (len >= outCap)) {
      return false;
    }
    for (uint32_t i = 0U; i < len; i++) {
      out[i] = src[i];
    }
    out[len] = '\0';
    return true;
  }

  return false;
}

static uint32_t
readPropU32 (IOService *provider, const char *key, uint32_t fallback)
{
  OSObject *obj = provider->getProperty (key);
  if (obj == nullptr) {
    return fallback;
  }

  if (OSNumber *num = OSDynamicCast (OSNumber, obj)) {
    return num->unsigned32BitValue ();
  }

  if (OSData *data = OSDynamicCast (OSData, obj)) {
    const uint8_t *b = static_cast<const uint8_t *> (data->getBytesNoCopy ());
    if ((b != nullptr) && (data->getLength () >= 4U)) {
      return AcUserPatcherCore::readLe32 (b);
    }
  }

  return fallback;
}

} // namespace

extern "C" __attribute__ ((visibility ("default"), used)) uint64_t
ac_user_patcher_cs_validate_page (vnode_t vp, void *pager, uint64_t offset, const void *data, int *validated_p,
                                  int *tainted_p, int *nx_p)
{
  uint64_t ret = ac_user_patcher_orig_cs_validate_page (vp, pager, offset, data, validated_p, tainted_p, nx_p);

  if (__atomic_load_n (&gPatcherActive, __ATOMIC_ACQUIRE) == 0U) {
    return ret;
  }

  if ((vp == nullptr) || (data == nullptr) || (validated_p == nullptr) || (*validated_p == 0)) {
    return ret;
  }

  if ((tainted_p != nullptr) && (*tainted_p != 0)) {
    return ret;
  }

  const char *name = vnode_getname (vp);
  if (name == nullptr) {
    return ret;
  }

  if (gRuleSet.hasMatchingRule (name)) {
    uint8_t *page = const_cast<uint8_t *> (static_cast<const uint8_t *> (data));

    AcUserPatcherCore::PagePatchResult res = gRuleSet.applyToPage (name, page, AcUserPatcherCore::kPageSize);
    if ((res.hitCount > 0U) && (res.dirtyEnd > res.dirtyStart)) {
      syncCodeRange (reinterpret_cast<uintptr_t> (page + res.dirtyStart), res.dirtyEnd - res.dirtyStart);

      for (uint32_t i = 0U; i < res.hitCount; i++) {
        IOLog ("AcUserPatcher: rule %u patched %s @ off 0x%llx+0x%x (%u bytes)\n", res.hits[i].ruleIndex, name,
               static_cast<unsigned long long> (offset), res.hits[i].pageOffset, res.hits[i].length);
      }
    }
  }

  vnode_putname (name);
  return ret;
}

class AcUserPatcher : public IOService {
OSDeclareDefaultStructors (AcUserPatcher)

  public : bool start (IOService *provider) override;
  void stop (IOService *provider) override;
};

#define super IOService
OSDefineMetaClassAndStructors (AcUserPatcher, IOService)

  bool AcUserPatcher::start (IOService *provider)
{
  if (!super::start (provider)) {
    return false;
  }

  if (provider == nullptr) {
    return false;
  }

  gRuleSet.reset ();

  for (uint32_t i = 0U; i < AcUserPatcherCore::kMaxRules; i++) {
    char keyTarget[32];
    char keyFind[32];
    char keyMask[32];
    char keyReplace[32];
    char keyReplaceMask[32];
    char keyCount[32];

    snprintf (keyTarget, sizeof (keyTarget), "patch-%u-target", i);
    snprintf (keyFind, sizeof (keyFind), "patch-%u-find", i);
    snprintf (keyMask, sizeof (keyMask), "patch-%u-mask", i);
    snprintf (keyReplace, sizeof (keyReplace), "patch-%u-replace", i);
    snprintf (keyReplaceMask, sizeof (keyReplaceMask), "patch-%u-replace-mask", i);
    snprintf (keyCount, sizeof (keyCount), "patch-%u-count", i);

    char target[AcUserPatcherCore::kMaxTargetLen];
    if (!readPropString (provider, keyTarget, target, sizeof (target))) {
      continue;
    }

    OSData *findData        = OSDynamicCast (OSData, provider->getProperty (keyFind));
    OSData *replaceData     = OSDynamicCast (OSData, provider->getProperty (keyReplace));
    OSData *maskData        = OSDynamicCast (OSData, provider->getProperty (keyMask));
    OSData *replaceMaskData = OSDynamicCast (OSData, provider->getProperty (keyReplaceMask));

    if ((findData == nullptr) || (replaceData == nullptr)) {
      IOLog ("AcUserPatcher: rule %u missing find/replace data\n", i);
      continue;
    }

    uint32_t len = findData->getLength ();
    if ((len == 0U) || (len > AcUserPatcherCore::kMaxPatternLen) || (replaceData->getLength () != len)) {
      IOLog ("AcUserPatcher: rule %u invalid pattern length %u\n", i, len);
      continue;
    }

    const uint8_t *maskBytes = nullptr;
    if (maskData != nullptr) {
      if (maskData->getLength () != len) {
        IOLog ("AcUserPatcher: rule %u mask length mismatch\n", i);
        continue;
      }
      maskBytes = static_cast<const uint8_t *> (maskData->getBytesNoCopy ());
    }

    const uint8_t *replaceMaskBytes = nullptr;
    if (replaceMaskData != nullptr) {
      if (replaceMaskData->getLength () != len) {
        IOLog ("AcUserPatcher: rule %u replace-mask length mismatch\n", i);
        continue;
      }
      replaceMaskBytes = static_cast<const uint8_t *> (replaceMaskData->getBytesNoCopy ());
    }

    uint32_t maxCount = readPropU32 (provider, keyCount, 0U);
    if (gRuleSet.addRule (target, static_cast<const uint8_t *> (findData->getBytesNoCopy ()), maskBytes,
                          static_cast<const uint8_t *> (replaceData->getBytesNoCopy ()), replaceMaskBytes, len,
                          maxCount)) {
      IOLog ("AcUserPatcher: loaded rule %u target=%s len=%u max=%u\n", i, target, len, maxCount);
    }
  }

  if (gRuleSet.count () > 0U) {
    __atomic_store_n (&gPatcherActive, 1U, __ATOMIC_RELEASE);
    IOLog ("AcUserPatcher: active with %u rule(s)\n", gRuleSet.count ());
  } else {
    IOLog ("AcUserPatcher: started with 0 rules (idle)\n");
  }

  registerService ();
  return true;
}

void
AcUserPatcher::stop (IOService *provider)
{
  __atomic_store_n (&gPatcherActive, 0U, __ATOMIC_RELEASE);
  super::stop (provider);
}

extern "C" kern_return_t
AcUserPatcherKmodStart (kmod_info_t *ki, void *data)
{
  return KERN_SUCCESS;
}

extern "C" kern_return_t
AcUserPatcherKmodStop (kmod_info_t *ki, void *data)
{
  __atomic_store_n (&gPatcherActive, 0U, __ATOMIC_RELEASE);
  return KERN_SUCCESS;
}

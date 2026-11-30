/* Copyright (c) Xen Project.
 * Copyright (c) Vates.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms,
 * with or without modification, are permitted provided
 * that the following conditions are met:
 *
 * *   Redistributions of source code must retain the above
 *     copyright notice, this list of conditions and the
 *     following disclaimer.
 * *   Redistributions in binary form must reproduce the above
 *     copyright notice, this list of conditions and the
 *     following disclaimer in the documentation and/or other
 *     materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND
 * CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef _XENVIF_GNTTAB_H
#define _XENVIF_GNTTAB_H

#include <ntddk.h>
#include <gnttab_interface.h>

#include "assert.h"
#include "util.h"

_IRQL_requires_max_(DISPATCH_LEVEL)
static FORCEINLINE VOID
__GnttabRevokeForeignAccess(
    _In_ PXENBUS_GNTTAB_INTERFACE   GnttabInterface,
    _In_ PXENBUS_GNTTAB_CACHE       Cache,
    _In_ BOOLEAN                    Locked,
    _In_ PXENBUS_GNTTAB_ENTRY       Entry
    )
{
    for (;;) {
        NTSTATUS    status;

        status = XENBUS_GNTTAB(TryRevokeForeignAccess,
                               GnttabInterface,
                               Cache,
                               Locked,
                               Entry);
        if (NT_SUCCESS(status))
            break;

        YieldProcessor();
    }
}

typedef struct _XENVIF_GNTTAB_PAGE {
    LIST_ENTRY              ListEntry;
    PMDL                    Mdl;
    PXENBUS_GNTTAB_ENTRY    Entry;
} XENVIF_GNTTAB_PAGE, *PXENVIF_GNTTAB_PAGE;

#define XENVIF_GNTTAB_PAGE_TAG  'PTNG'

_Check_return_
_Ret_maybenull_
_IRQL_requires_max_(DISPATCH_LEVEL)
static FORCEINLINE PXENVIF_GNTTAB_PAGE
__GnttabAllocatePage(
    VOID
    )
{
    PXENVIF_GNTTAB_PAGE Page;

    Page = __AllocatePoolWithTag(NonPagedPool,
                                 sizeof (XENVIF_GNTTAB_PAGE),
                                 XENVIF_GNTTAB_PAGE_TAG);
    if (Page == NULL)
        goto fail1;

    Page->Mdl = __AllocatePage();
    if (Page->Mdl == NULL)
        goto fail2;

    return Page;

fail2:
    __FreePoolWithTag(Page, XENVIF_GNTTAB_PAGE_TAG);

fail1:
    return NULL;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
static FORCEINLINE VOID
__GnttabFreePage(
    _In_ _Post_ptr_invalid_ PXENVIF_GNTTAB_PAGE Page
    )
{
    ASSERT3P(Page->Entry, ==, NULL);
    ASSERT(IsZeroMemory(&Page->ListEntry, sizeof (LIST_ENTRY)));

    __FreePage(Page->Mdl);
    Page->Mdl = NULL;

    ASSERT(IsZeroMemory(Page, sizeof (XENVIF_GNTTAB_PAGE)));
    __FreePoolWithTag(Page, XENVIF_GNTTAB_PAGE_TAG);
}

// Returns TRUE if the page was deferred.
_Check_return_
_IRQL_requires_(DISPATCH_LEVEL)
static FORCEINLINE BOOLEAN
__GnttabReleasePage(
    _In_ PXENBUS_GNTTAB_INTERFACE   GnttabInterface,
    _In_ PXENBUS_GNTTAB_CACHE       Cache,
    _In_ BOOLEAN                    Locked,
    _In_ _Post_ptr_invalid_ PXENVIF_GNTTAB_PAGE Page,
    _Inout_ PLIST_ENTRY             Deferred
    )
{
    NTSTATUS                        status;

    if (Page->Entry != NULL) {
        status = XENBUS_GNTTAB(TryRevokeForeignAccess,
                               GnttabInterface,
                               Cache,
                               Locked,
                               Page->Entry);
        if (!NT_SUCCESS(status)) {
            InsertTailList(Deferred, &Page->ListEntry);
            return TRUE;
        }

        Page->Entry = NULL;
    }

    __GnttabFreePage(Page);
    return FALSE;
}

// Returns the number of pages freed.
_IRQL_requires_(DISPATCH_LEVEL)
static FORCEINLINE ULONG
__GnttabReclaimPages(
    _In_ PXENBUS_GNTTAB_INTERFACE   GnttabInterface,
    _In_ PXENBUS_GNTTAB_CACHE       Cache,
    _In_ BOOLEAN                    Locked,
    _Inout_ PLIST_ENTRY             Deferred
    )
{
    PLIST_ENTRY                     ListEntry;
    ULONG                           Count;

    Count = 0;

    ListEntry = Deferred->Flink;
    while (ListEntry != Deferred) {
        PLIST_ENTRY         Next = ListEntry->Flink;
        PXENVIF_GNTTAB_PAGE Page;
        NTSTATUS            status;

        Page = CONTAINING_RECORD(ListEntry, XENVIF_GNTTAB_PAGE, ListEntry);
        ASSERT(Page->Entry != NULL);

        status = XENBUS_GNTTAB(TryRevokeForeignAccess,
                               GnttabInterface,
                               Cache,
                               Locked,
                               Page->Entry);
        if (NT_SUCCESS(status)) {
            RemoveEntryList(ListEntry);
            RtlZeroMemory(ListEntry, sizeof (LIST_ENTRY));

            Page->Entry = NULL;
            __GnttabFreePage(Page);

            Count++;
        }

        ListEntry = Next;
    }

    return Count;
}

#endif  // _XENVIF_GNTTAB_H

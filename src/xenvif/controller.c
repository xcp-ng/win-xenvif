/* Copyright (c) Xen Project.
 * Copyright (c) Cloud Software Group, Inc.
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
 *     following disclaimer in the documetation and/or other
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

#include <ntddk.h>
#include <procgrp.h>
#include <ntstrsafe.h>
#include <stdarg.h>
#include <stdlib.h>
#include <xen.h>

#include <debug_interface.h>
#include <store_interface.h>
#include <cache_interface.h>
#include <gnttab_interface.h>
#include <evtchn_interface.h>

#include "pdo.h"
#include "frontend.h"
#include "controller.h"
#include "vif.h"
#include "thread.h"
#include "gnttab.h"
#include "registry.h"
#include "dbg_print.h"
#include "assert.h"
#include "util.h"

extern ULONG
NTAPI
RtlRandomEx (
    _Inout_ PULONG  Seed
    );

#define MAXNAMELEN  128

struct _XENVIF_CONTROLLER {
    PXENVIF_FRONTEND                    Frontend;
    KSPIN_LOCK                          Lock;
    PXENBUS_GNTTAB_CACHE                GnttabCache;
    PXENVIF_GNTTAB_PAGE                 Page;
    xen_netif_ctrl_front_ring_t         Front;
    xen_netif_ctrl_sring_t              *Shared;
    LIST_ENTRY                          Deferred;
    ULONG                               PagesDeferred;
    ULONG                               PagesReclaimed;
    PXENBUS_EVTCHN_CHANNEL              Channel;
    ULONG                               Events;
    BOOLEAN                             Connected;
    BOOLEAN                             Enabled;
    USHORT                              RequestId;
    struct xen_netif_ctrl_request       Request;
    struct xen_netif_ctrl_response      Response;
    XENBUS_GNTTAB_INTERFACE             GnttabInterface;
    XENBUS_EVTCHN_INTERFACE             EvtchnInterface;
    XENBUS_STORE_INTERFACE              StoreInterface;
    XENBUS_DEBUG_INTERFACE              DebugInterface;
    PXENBUS_DEBUG_CALLBACK              DebugCallback;
};

#define XENVIF_CONTROLLER_TAG  'TNOC'

static FORCEINLINE PVOID
__ControllerAllocate(
    _In_ ULONG  Length
    )
{
    return __AllocatePoolWithTag(NonPagedPool, Length, XENVIF_CONTROLLER_TAG);
}

static FORCEINLINE VOID
__ControllerFree(
    _In_ PVOID  Buffer
    )
{
    __FreePoolWithTag(Buffer, XENVIF_CONTROLLER_TAG);
}

_Acquires_nonreentrant_lock_(Controller->Lock)
static FORCEINLINE VOID
_IRQL_requires_(DISPATCH_LEVEL)
__ControllerAcquireLock(
    _Inout_ PXENVIF_CONTROLLER    Controller
    )
{
    ASSERT3U(KeGetCurrentIrql(), ==, DISPATCH_LEVEL);

    KeAcquireSpinLockAtDpcLevel(&Controller->Lock);
}

_Requires_lock_held_(Controller->Lock)
_Releases_lock_(Controller->Lock)
static FORCEINLINE VOID
_IRQL_requires_(DISPATCH_LEVEL)
__ControllerReleaseLock(
    _Inout_ PXENVIF_CONTROLLER    Controller
    )
{
    KeReleaseSpinLockFromDpcLevel(&Controller->Lock);
}

_Acquires_nonreentrant_lock_(Controller->Lock)
_IRQL_requires_(DISPATCH_LEVEL)
static VOID
ControllerAcquireLock(
    _Inout_ PXENVIF_CONTROLLER    Controller
    )
{
    __ControllerAcquireLock(Controller);
}

_Requires_lock_held_(Controller->Lock)
_Releases_lock_(Controller->Lock)
_IRQL_requires_(DISPATCH_LEVEL)
static VOID
ControllerReleaseLock(
    _Inout_ PXENVIF_CONTROLLER    Controller
    )
{
    __ControllerReleaseLock(Controller);
}

_IRQL_requires_min_(DISPATCH_LEVEL)
static FORCEINLINE VOID
__ControllerSend(
    _In_ PXENVIF_CONTROLLER Controller
    )
{
    (VOID) XENBUS_EVTCHN(Send,
                         &Controller->EvtchnInterface,
                         Controller->Channel);
}

VOID
ControllerPoll(
    _In_ PXENVIF_CONTROLLER         Controller
    )
{
    RING_IDX                        rsp_prod;
    RING_IDX                        rsp_cons;
    struct xen_netif_ctrl_response  *rsp;

    KeMemoryBarrier();

    rsp_prod = Controller->Shared->rsp_prod;
    rsp_cons = Controller->Front.rsp_cons;

    KeMemoryBarrier();

    if (rsp_cons == rsp_prod)
        return;

    rsp = RING_GET_RESPONSE(&Controller->Front, rsp_cons);
    rsp_cons++;

    Controller->Response = *rsp;

    KeMemoryBarrier();

    Controller->Front.rsp_cons = rsp_cons;
    Controller->Shared->rsp_event = rsp_cons + 1;
}

_IRQL_requires_min_(DISPATCH_LEVEL)
static NTSTATUS
ControllerPutRequest(
    _Out_ PXENVIF_CONTROLLER        Controller,
    _In_ USHORT                     Type,
    _In_ ULONG                      Data0,
    _In_ ULONG                      Data1,
    _In_ ULONG                      Data2
    )
{
    RING_IDX                        req_prod;
    struct xen_netif_ctrl_request   *req;
    BOOLEAN                         Notify;
    NTSTATUS                        status;

    status = STATUS_NOT_SUPPORTED;
    if (!Controller->Enabled)
        goto fail1;

    status = STATUS_INSUFFICIENT_RESOURCES;
    if (RING_FULL(&Controller->Front))
        goto fail2;

    Controller->Request.type = Type;

    Controller->Request.id = Controller->RequestId++;
    if (Controller->Request.id == 0) // Make sure we skip zero
        Controller->Request.id = Controller->RequestId++;

    Controller->Request.data[0] = Data0;
    Controller->Request.data[1] = Data1;
    Controller->Request.data[2] = Data2;

    req_prod = Controller->Front.req_prod_pvt;

    req = RING_GET_REQUEST(&Controller->Front, req_prod);
    req_prod++;

    *req = Controller->Request;

    KeMemoryBarrier();

    Controller->Front.req_prod_pvt = req_prod;

#pragma warning (push)
#pragma warning (disable:4244)

    // Make the requests visible to the backend
    RING_PUSH_REQUESTS_AND_CHECK_NOTIFY(&Controller->Front, Notify);

#pragma warning (pop)

    if (Notify)
        __ControllerSend(Controller);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

#define XENVIF_CONTROLLER_POLL_PERIOD   TIME_MS(100)
#define XENVIF_CONTROLLER_MAX_WAIT      TIME_S(5)

_IRQL_requires_(DISPATCH_LEVEL)
static NTSTATUS
ControllerGetResponse(
    _In_ PXENVIF_CONTROLLER         Controller,
    _Out_opt_ PULONG                Data
    )
{
    LARGE_INTEGER                   PollTimeout;
    LARGE_INTEGER                   MaxTimeout;
    LARGE_INTEGER                   Start;
    NTSTATUS                        status;

    PollTimeout.QuadPart = TIME_RELATIVE(XENVIF_CONTROLLER_POLL_PERIOD);
    MaxTimeout.QuadPart = TIME_RELATIVE(XENVIF_CONTROLLER_MAX_WAIT);

    KeQuerySystemTime(&Start);

    for (;;) {
        ULONG   Count;

        Count = XENBUS_EVTCHN(GetCount,
                              &Controller->EvtchnInterface,
                              Controller->Channel);

        ControllerPoll(Controller);
        KeMemoryBarrier();

        if (Controller->Response.id == Controller->Request.id)
            break;

        status = XENBUS_EVTCHN(Wait,
                               &Controller->EvtchnInterface,
                               Controller->Channel,
                               Count + 1,
                               &PollTimeout);
        if (status == STATUS_TIMEOUT) {
            LARGE_INTEGER       Now;
            LONGLONG            Delta;

            KeQuerySystemTime(&Now);

            // Relative timeout
            Delta = Now.QuadPart - Start.QuadPart;
            if (Delta > -MaxTimeout.QuadPart)
                break;

            __ControllerSend(Controller);
        }
    }

    // Use STATUS_TRANSACTION_TIMED_OUT as an error code since STATUS_TIMEOUT is
    // a success code.
    if (Controller->Response.id != Controller->Request.id) {
        status = STATUS_TRANSACTION_TIMED_OUT;
        goto done;
    }

    ASSERT3U(Controller->Response.type, ==, Controller->Request.type);

    switch (Controller->Response.status) {
    case XEN_NETIF_CTRL_STATUS_SUCCESS:
        status = STATUS_SUCCESS;
        break;

    case XEN_NETIF_CTRL_STATUS_NOT_SUPPORTED:
        status = STATUS_NOT_SUPPORTED;
        break;

    case XEN_NETIF_CTRL_STATUS_INVALID_PARAMETER:
        status = STATUS_INVALID_PARAMETER;
        break;

    case XEN_NETIF_CTRL_STATUS_BUFFER_OVERFLOW:
        status = STATUS_BUFFER_OVERFLOW;
        break;

    default:
        status = STATUS_UNSUCCESSFUL;
        break;
    }

    if (NT_SUCCESS(status) && Data != NULL)
        *Data = Controller->Response.data;

done:
    RtlZeroMemory(&Controller->Request,
                  sizeof (struct xen_netif_ctrl_request));
    RtlZeroMemory(&Controller->Response,
                  sizeof (struct xen_netif_ctrl_response));

    return status;
}

KSERVICE_ROUTINE    ControllerEvtchnCallback;

_Use_decl_annotations_
BOOLEAN
ControllerEvtchnCallback(
    PKINTERRUPT                 InterruptObject,
    PVOID                       Argument
    )
{
    PXENVIF_CONTROLLER          Controller = Argument;

    UNREFERENCED_PARAMETER(InterruptObject);

    ASSERT(Controller != NULL);

    Controller->Events++;

    return TRUE;
}

static VOID
ControllerDebugCallback(
    _In_ PVOID          Argument,
    _In_ BOOLEAN        Crashing
    )
{
    PXENVIF_CONTROLLER  Controller = Argument;

    UNREFERENCED_PARAMETER(Crashing);

    XENBUS_DEBUG(Printf,
                 &Controller->DebugInterface,
                 "PagesDeferred = %lu PagesReclaimed = %lu\n",
                 Controller->PagesDeferred,
                 Controller->PagesReclaimed);
}

_IRQL_requires_(DISPATCH_LEVEL)
static NTSTATUS
__ControllerCreateGnttabCache(
    _Inout_ PXENVIF_CONTROLLER  Controller
    )
{
    CHAR                        Name[MAXNAMELEN];
    ULONG                       Index;
    NTSTATUS                    status;

    ASSERT3P(Controller->GnttabCache, ==, NULL);

    status = RtlStringCbPrintfA(Name,
                                sizeof (Name),
                                "%s_controller",
                                FrontendGetPath(Controller->Frontend));
    if (!NT_SUCCESS(status))
        goto fail1;

    for (Index = 0; Name[Index] != '\0'; Index++)
        if (Name[Index] == '/')
            Name[Index] = '_';

    status = XENBUS_GNTTAB(Acquire, &Controller->GnttabInterface);
    if (!NT_SUCCESS(status))
        goto fail2;

    status = XENBUS_GNTTAB(CreateCache,
                           &Controller->GnttabInterface,
                           Name,
                           0,
                           0,
                           ControllerAcquireLock,
                           ControllerReleaseLock,
                           Controller,
                           &Controller->GnttabCache);
    if (!NT_SUCCESS(status))
        goto fail3;

    return STATUS_SUCCESS;

fail3:
    Error("fail3\n");

    XENBUS_GNTTAB(Release, &Controller->GnttabInterface);

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_Requires_lock_not_held_(Controller->Lock)
_IRQL_requires_(DISPATCH_LEVEL)
static VOID
__ControllerDestroyGnttabCache(
    _Inout_ PXENVIF_CONTROLLER  Controller
    )
{
    ASSERT(IsListEmpty(&Controller->Deferred));

    XENBUS_GNTTAB(DestroyCache,
                  &Controller->GnttabInterface,
                  Controller->GnttabCache);
    Controller->GnttabCache = NULL;

    XENBUS_GNTTAB(Release, &Controller->GnttabInterface);
}

_Requires_lock_held_(Controller->Lock)
_IRQL_requires_(DISPATCH_LEVEL)
static VOID
__ControllerReleasePage(
    _Inout_ PXENVIF_CONTROLLER                  Controller,
    _In_ _Post_ptr_invalid_ PXENVIF_GNTTAB_PAGE Page
    )
{
    if (__GnttabReleasePage(&Controller->GnttabInterface,
                            Controller->GnttabCache,
                            TRUE,
                            Page,
                            &Controller->Deferred)) {
        Warning("%s: deferring page\n",
                FrontendGetPath(Controller->Frontend));

        Controller->PagesDeferred++;
    }
}

_Requires_lock_held_(Controller->Lock)
_IRQL_requires_(DISPATCH_LEVEL)
static VOID
__ControllerReleaseRing(
    _Inout_ PXENVIF_CONTROLLER  Controller
    )
{
    PXENVIF_GNTTAB_PAGE         Page;

    RtlZeroMemory(&Controller->Front,
                  sizeof (struct xen_netif_ctrl_front_ring));
    RtlZeroMemory(Controller->Shared, PAGE_SIZE);

    Controller->Shared = NULL;

    Page = Controller->Page;
    Controller->Page = NULL;

    __ControllerReleasePage(Controller, Page);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
ControllerInitialize(
    _In_ PXENVIF_FRONTEND       Frontend,
    _Outptr_ PXENVIF_CONTROLLER *Controller
    )
{
    LARGE_INTEGER               Now;
    ULONG                       Seed;
    NTSTATUS                    status;

    *Controller = __ControllerAllocate(sizeof (XENVIF_CONTROLLER));

    status = STATUS_NO_MEMORY;
    if (*Controller == NULL)
        goto fail1;

    FdoGetDebugInterface(PdoGetFdo(FrontendGetPdo(Frontend)),
                         &(*Controller)->DebugInterface);

    FdoGetStoreInterface(PdoGetFdo(FrontendGetPdo(Frontend)),
                         &(*Controller)->StoreInterface);

    FdoGetGnttabInterface(PdoGetFdo(FrontendGetPdo(Frontend)),
                          &(*Controller)->GnttabInterface);

    FdoGetEvtchnInterface(PdoGetFdo(FrontendGetPdo(Frontend)),
                          &(*Controller)->EvtchnInterface);

    KeInitializeSpinLock(&(*Controller)->Lock);
    InitializeListHead(&(*Controller)->Deferred);

    KeQuerySystemTime(&Now);
    Seed = Now.LowPart;

    (*Controller)->RequestId = (USHORT)RtlRandomEx(&Seed);

    (*Controller)->Frontend = Frontend;

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerConnect(
    _Out_ PXENVIF_CONTROLLER    Controller
    )
{
    PXENVIF_FRONTEND            Frontend;
    PCHAR                       Buffer;
    BOOLEAN                     Feature;
    PMDL                        Mdl;
    PFN_NUMBER                  Pfn;
    NTSTATUS                    status;

    Trace("====>\n");

    Frontend = Controller->Frontend;

    status = XENBUS_DEBUG(Acquire, &Controller->DebugInterface);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = XENBUS_STORE(Acquire, &Controller->StoreInterface);
    if (!NT_SUCCESS(status))
        goto fail2;

    status = XENBUS_EVTCHN(Acquire, &Controller->EvtchnInterface);
    if (!NT_SUCCESS(status))
        goto fail3;

    status = XENBUS_GNTTAB(Acquire, &Controller->GnttabInterface);
    if (!NT_SUCCESS(status))
        goto fail4;

    status = XENBUS_STORE(Read,
                          &Controller->StoreInterface,
                          NULL,
                          FrontendGetBackendPath(Frontend),
                          "feature-ctrl-ring",
                          &Buffer);
    if (!NT_SUCCESS(status)) {
        Feature = FALSE;
    } else {
        Feature = (BOOLEAN)strtol(Buffer, NULL, 2);

        XENBUS_STORE(Free,
                     &Controller->StoreInterface,
                     Buffer);
    }

    if (!Feature)
        goto done;

    if (Controller->GnttabCache == NULL) {
        status = __ControllerCreateGnttabCache(Controller);
        if (!NT_SUCCESS(status))
            goto fail5;
    }

    Controller->Page = __GnttabAllocatePage();

    status = STATUS_NO_MEMORY;
    if (Controller->Page == NULL)
        goto fail6;

    Mdl = Controller->Page->Mdl;

    ASSERT(Mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA);
    Controller->Shared = Mdl->MappedSystemVa;
    ASSERT(Controller->Shared != NULL);

    SHARED_RING_INIT(Controller->Shared);
    FRONT_RING_INIT(&Controller->Front, Controller->Shared, PAGE_SIZE);
    ASSERT3P(Controller->Front.sring, ==, Controller->Shared);

    Pfn = MmGetMdlPfnArray(Mdl)[0];

    status = XENBUS_GNTTAB(PermitForeignAccess,
                           &Controller->GnttabInterface,
                           Controller->GnttabCache,
                           FALSE,
                           FrontendGetBackendDomain(Frontend),
                           Pfn,
                           FALSE,
                           &Controller->Page->Entry);
    if (!NT_SUCCESS(status))
        goto fail7;

    Controller->Channel = XENBUS_EVTCHN(Open,
                                        &Controller->EvtchnInterface,
                                        XENBUS_EVTCHN_TYPE_UNBOUND,
                                        ControllerEvtchnCallback,
                                        Controller,
                                        FrontendGetBackendDomain(Frontend),
                                        FALSE);

    status = STATUS_UNSUCCESSFUL;
    if (Controller->Channel == NULL)
        goto fail8;

    (VOID) XENBUS_EVTCHN(Unmask,
                         &Controller->EvtchnInterface,
                         Controller->Channel,
                         FALSE,
                         TRUE);

    status = XENBUS_DEBUG(Register,
                          &Controller->DebugInterface,
                          __MODULE__ "|CONTROLLER",
                          ControllerDebugCallback,
                          Controller,
                          &Controller->DebugCallback);
    if (!NT_SUCCESS(status))
        goto fail9;

    __ControllerAcquireLock(Controller);

    Controller->Connected = TRUE;

    __ControllerReleaseLock(Controller);

done:
    Trace("<====\n");
    return STATUS_SUCCESS;

fail9:
    Error("fail9\n");

    XENBUS_EVTCHN(Close,
                  &Controller->EvtchnInterface,
                  Controller->Channel);
    Controller->Channel = NULL;

    Controller->Events = 0;

fail8:
    Error("fail8\n");

fail7:
    Error("fail7\n");

    __ControllerAcquireLock(Controller);
    __ControllerReleaseRing(Controller);
    __ControllerReleaseLock(Controller);

fail6:
    Error("fail6\n");

fail5:
    Error("fail5\n");

    XENBUS_GNTTAB(Release, &Controller->GnttabInterface);

fail4:
    Error("fail4\n");

    XENBUS_EVTCHN(Release, &Controller->EvtchnInterface);

fail3:
    Error("fail3\n");

    XENBUS_STORE(Release, &Controller->StoreInterface);

fail2:
    Error("fail2\n");

    XENBUS_DEBUG(Release, &Controller->DebugInterface);

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerStoreWrite(
    _In_ PXENVIF_CONTROLLER         Controller,
    _In_ PXENBUS_STORE_TRANSACTION  Transaction
    )
{
    PXENVIF_FRONTEND                Frontend;
    ULONG                           Port;
    NTSTATUS                        status;

    if (!Controller->Connected)
        goto done;

    Frontend = Controller->Frontend;

    status = XENBUS_STORE(Printf,
                          &Controller->StoreInterface,
                          Transaction,
                          FrontendGetPath(Frontend),
                          "ctrl-ring-ref",
                          "%u",
                          XENBUS_GNTTAB(GetReference,
                                        &Controller->GnttabInterface,
                                        Controller->Page->Entry));
    if (!NT_SUCCESS(status))
        goto fail1;

    Port = XENBUS_EVTCHN(GetPort,
                         &Controller->EvtchnInterface,
                         Controller->Channel);

    status = XENBUS_STORE(Printf,
                          &Controller->StoreInterface,
                          Transaction,
                          FrontendGetPath(Frontend),
                          "event-channel-ctrl",
                          "%u",
                          Port);
    if (!NT_SUCCESS(status))
        goto fail2;

done:
    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

VOID
ControllerEnable(
    _Out_ PXENVIF_CONTROLLER    Controller
    )
{
    __ControllerAcquireLock(Controller);

    Controller->Enabled = TRUE;

    __ControllerReleaseLock(Controller);

    Trace("<===>\n");
}

VOID
ControllerDisable(
    _Out_ PXENVIF_CONTROLLER    Controller
    )
{
    __ControllerAcquireLock(Controller);

    Controller->Enabled = FALSE;

    __ControllerReleaseLock(Controller);

    Trace("<===>\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
VOID
ControllerDisconnect(
    _Out_ PXENVIF_CONTROLLER    Controller
    )
{
    Trace("====>\n");

    __ControllerAcquireLock(Controller);

    if (!Controller->Connected) {
        __ControllerReleaseLock(Controller);
        goto done;
    }

    Controller->Connected = FALSE;

    __ControllerReleaseLock(Controller);

    XENBUS_DEBUG(Deregister,
                 &Controller->DebugInterface,
                 Controller->DebugCallback);
    Controller->DebugCallback = NULL;

    XENBUS_EVTCHN(Close,
                  &Controller->EvtchnInterface,
                  Controller->Channel);
    Controller->Channel = NULL;

    Controller->Events = 0;

    __ControllerAcquireLock(Controller);
    __ControllerReleaseRing(Controller);
    __ControllerReleaseLock(Controller);

done:
    XENBUS_GNTTAB(Release, &Controller->GnttabInterface);

    XENBUS_EVTCHN(Release, &Controller->EvtchnInterface);

    XENBUS_STORE(Release, &Controller->StoreInterface);

    XENBUS_DEBUG(Release, &Controller->DebugInterface);

    Trace("<====\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
BOOLEAN
ControllerReclaim(
    _In_ PXENVIF_CONTROLLER Controller
    )
{
    BOOLEAN                 Deferring;

    if (IsListEmpty(&Controller->Deferred))
        return FALSE;

    __ControllerAcquireLock(Controller);

    if (!IsListEmpty(&Controller->Deferred))
        Controller->PagesReclaimed +=
            __GnttabReclaimPages(&Controller->GnttabInterface,
                                 Controller->GnttabCache,
                                 TRUE,
                                 &Controller->Deferred);

    Deferring = !IsListEmpty(&Controller->Deferred);

    __ControllerReleaseLock(Controller);

    return Deferring;
}

_IRQL_requires_(DISPATCH_LEVEL)
VOID
ControllerD0ToD3(
    _In_ PXENVIF_CONTROLLER Controller
    )
{
    ASSERT(!Controller->Connected);

    BUG_ON(ControllerReclaim(Controller));

    if (Controller->GnttabCache != NULL)
        __ControllerDestroyGnttabCache(Controller);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
ControllerTeardown(
    _Out_ PXENVIF_CONTROLLER    Controller
    )
{
    ASSERT3U(KeGetCurrentIrql(), ==, PASSIVE_LEVEL);

    BUG_ON(!IsListEmpty(&Controller->Deferred));
    RtlZeroMemory(&Controller->Deferred, sizeof (LIST_ENTRY));

    ASSERT3P(Controller->GnttabCache, ==, NULL);

    Controller->PagesDeferred = 0;
    Controller->PagesReclaimed = 0;

    Controller->Frontend = NULL;

    Controller->RequestId = 0;

    RtlZeroMemory(&Controller->Lock,
                  sizeof (KSPIN_LOCK));

    RtlZeroMemory(&Controller->GnttabInterface,
                  sizeof (XENBUS_GNTTAB_INTERFACE));

    RtlZeroMemory(&Controller->StoreInterface,
                  sizeof (XENBUS_STORE_INTERFACE));

    RtlZeroMemory(&Controller->DebugInterface,
                  sizeof (XENBUS_DEBUG_INTERFACE));

    RtlZeroMemory(&Controller->EvtchnInterface,
                  sizeof (XENBUS_EVTCHN_INTERFACE));

    ASSERT(IsZeroMemory(Controller, sizeof (XENVIF_CONTROLLER)));
    __ControllerFree(Controller);
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerSetHashAlgorithm(
    _Out_ PXENVIF_CONTROLLER    Controller,
    _In_ ULONG                  Algorithm
    )
{
    PXENVIF_FRONTEND            Frontend;
    NTSTATUS                    status;

    Frontend = Controller->Frontend;

    __ControllerAcquireLock(Controller);

    status = ControllerPutRequest(Controller,
                                  XEN_NETIF_CTRL_TYPE_SET_HASH_ALGORITHM,
                                  Algorithm,
                                  0,
                                  0);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = ControllerGetResponse(Controller, NULL);
    if (!NT_SUCCESS(status))
        goto fail2;

    __ControllerReleaseLock(Controller);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    __ControllerReleaseLock(Controller);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerGetHashFlags(
    _Out_ PXENVIF_CONTROLLER    Controller,
    _Out_ PULONG                Flags
    )
{
    PXENVIF_FRONTEND            Frontend;
    NTSTATUS                    status;

    Frontend = Controller->Frontend;

    __ControllerAcquireLock(Controller);

    status = ControllerPutRequest(Controller,
                                  XEN_NETIF_CTRL_TYPE_GET_HASH_FLAGS,
                                  0,
                                  0,
                                  0);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = ControllerGetResponse(Controller, Flags);
    if (!NT_SUCCESS(status))
        goto fail2;

    __ControllerReleaseLock(Controller);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    __ControllerReleaseLock(Controller);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerSetHashFlags(
    _Out_ PXENVIF_CONTROLLER    Controller,
    _In_ ULONG                  Flags
    )
{
    PXENVIF_FRONTEND            Frontend;
    NTSTATUS                    status;

    Frontend = Controller->Frontend;

    __ControllerAcquireLock(Controller);

    status = ControllerPutRequest(Controller,
                                  XEN_NETIF_CTRL_TYPE_SET_HASH_FLAGS,
                                  Flags,
                                  0,
                                  0);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = ControllerGetResponse(Controller, NULL);
    if (!NT_SUCCESS(status))
        goto fail2;

    __ControllerReleaseLock(Controller);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    __ControllerReleaseLock(Controller);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerSetHashKey(
    _Out_ PXENVIF_CONTROLLER        Controller,
    _In_reads_bytes_(Size) PUCHAR   Key,
    _In_ ULONG                      Size
    )
{
    PXENVIF_FRONTEND                Frontend;
    PMDL                            Mdl;
    PUCHAR                          Buffer;
    PFN_NUMBER                      Pfn;
    PXENBUS_GNTTAB_ENTRY            Entry;
    NTSTATUS                        status;

    Frontend = Controller->Frontend;

    __ControllerAcquireLock(Controller);

    Mdl = __AllocatePage();

    status = STATUS_NO_MEMORY;
    if (Mdl == NULL)
        goto fail1;

    ASSERT(Mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA);
    Buffer = Mdl->MappedSystemVa;
    ASSERT(Buffer != NULL);

    RtlCopyMemory(Buffer, Key, Size);

    Pfn = MmGetMdlPfnArray(Mdl)[0];

    status = XENBUS_GNTTAB(PermitForeignAccess,
                           &Controller->GnttabInterface,
                           Controller->GnttabCache,
                           TRUE,
                           FrontendGetBackendDomain(Frontend),
                           Pfn,
                           TRUE,
                           &Entry);
    if (!NT_SUCCESS(status))
        goto fail2;

    status = ControllerPutRequest(Controller,
                                  XEN_NETIF_CTRL_TYPE_SET_HASH_KEY,
                                  XENBUS_GNTTAB(GetReference,
                                                &Controller->GnttabInterface,
                                                Entry),
                                  Size,
                                  0);
    if (!NT_SUCCESS(status))
        goto fail3;

    status = ControllerGetResponse(Controller, NULL);
    if (!NT_SUCCESS(status))
        goto fail4;

    (VOID) __GnttabRevokeForeignAccess(&Controller->GnttabInterface,
                                       Controller->GnttabCache,
                                       TRUE,
                                       Entry);

    __FreePage(Mdl);

    __ControllerReleaseLock(Controller);

    return STATUS_SUCCESS;

fail4:
    Error("fail4\n");

fail3:
    Error("fail3\n");

    (VOID) __GnttabRevokeForeignAccess(&Controller->GnttabInterface,
                                       Controller->GnttabCache,
                                       TRUE,
                                       Entry);

fail2:
    Error("fail2\n");

    __FreePage(Mdl);

fail1:
    Error("fail1 (%08x)\n", status);

    __ControllerReleaseLock(Controller);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerGetHashMappingSize(
    _Out_ PXENVIF_CONTROLLER    Controller,
    _Out_ PULONG                Size
    )
{
    PXENVIF_FRONTEND            Frontend;
    NTSTATUS                    status;

    Frontend = Controller->Frontend;

    __ControllerAcquireLock(Controller);

    status = ControllerPutRequest(Controller,
                                  XEN_NETIF_CTRL_TYPE_GET_HASH_MAPPING_SIZE,
                                  0,
                                  0,
                                  0);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = ControllerGetResponse(Controller, Size);
    if (!NT_SUCCESS(status))
        goto fail2;

    __ControllerReleaseLock(Controller);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    __ControllerReleaseLock(Controller);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerSetHashMappingSize(
    _Out_ PXENVIF_CONTROLLER    Controller,
    _In_ ULONG                  Size
    )
{
    PXENVIF_FRONTEND            Frontend;
    NTSTATUS                    status;

    Frontend = Controller->Frontend;

    __ControllerAcquireLock(Controller);

    status = ControllerPutRequest(Controller,
                                  XEN_NETIF_CTRL_TYPE_SET_HASH_MAPPING_SIZE,
                                  Size,
                                  0,
                                  0);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = ControllerGetResponse(Controller, NULL);
    if (!NT_SUCCESS(status))
        goto fail2;

    __ControllerReleaseLock(Controller);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    __ControllerReleaseLock(Controller);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
NTSTATUS
ControllerSetHashMapping(
    _Out_ PXENVIF_CONTROLLER        Controller,
    _In_reads_bytes_(Size) PULONG   Mapping,
    _In_ ULONG                      Size,
    _In_ ULONG                      Offset
    )
{
    PXENVIF_FRONTEND                Frontend;
    PMDL                            Mdl;
    PUCHAR                          Buffer;
    PFN_NUMBER                      Pfn;
    PXENBUS_GNTTAB_ENTRY            Entry;
    NTSTATUS                        status;

    Frontend = Controller->Frontend;

    __ControllerAcquireLock(Controller);

    status = STATUS_INVALID_PARAMETER;
    if (Size * sizeof (ULONG) > PAGE_SIZE)
        goto fail1;

    Mdl = __AllocatePage();

    status = STATUS_NO_MEMORY;
    if (Mdl == NULL)
        goto fail2;

    ASSERT(Mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA);
    Buffer = Mdl->MappedSystemVa;
    ASSERT(Buffer != NULL);

    RtlCopyMemory(Buffer, Mapping, Size * sizeof (ULONG));

    Pfn = MmGetMdlPfnArray(Mdl)[0];

    status = XENBUS_GNTTAB(PermitForeignAccess,
                           &Controller->GnttabInterface,
                           Controller->GnttabCache,
                           TRUE,
                           FrontendGetBackendDomain(Frontend),
                           Pfn,
                           TRUE,
                           &Entry);
    if (!NT_SUCCESS(status))
        goto fail3;

    status = ControllerPutRequest(Controller,
                                  XEN_NETIF_CTRL_TYPE_SET_HASH_MAPPING,
                                  XENBUS_GNTTAB(GetReference,
                                                &Controller->GnttabInterface,
                                                Entry),
                                  Size,
                                  Offset);
    if (!NT_SUCCESS(status))
        goto fail4;

    status = ControllerGetResponse(Controller, NULL);
    if (!NT_SUCCESS(status))
        goto fail5;

    (VOID) __GnttabRevokeForeignAccess(&Controller->GnttabInterface,
                                       Controller->GnttabCache,
                                       TRUE,
                                       Entry);

    __FreePage(Mdl);

    __ControllerReleaseLock(Controller);

    return STATUS_SUCCESS;

fail5:
    Error("fail5\n");

fail4:
    Error("fail4\n");

    (VOID) __GnttabRevokeForeignAccess(&Controller->GnttabInterface,
                                       Controller->GnttabCache,
                                       TRUE,
                                       Entry);

fail3:
    Error("fail3\n");

    __FreePage(Mdl);

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    __ControllerReleaseLock(Controller);

    return status;
}

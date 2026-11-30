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

#include <ntddk.h>
#include <procgrp.h>
#include <ntstrsafe.h>
#include <stdlib.h>
#include <netioapi.h>
#include <xen.h>

#include "driver.h"
#include "registry.h"
#include "fdo.h"
#include "pdo.h"
#include "thread.h"
#include "frontend.h"
#include "names.h"
#include "mac.h"
#include "tcpip.h"
#include "receiver.h"
#include "transmitter.h"
#include "link.h"
#include "dbg_print.h"
#include "assert.h"
#include "util.h"

typedef struct _XENVIF_FRONTEND_STATISTICS {
    ULONGLONG   Value[XENVIF_VIF_STATISTIC_COUNT];
} XENVIF_FRONTEND_STATISTICS, *PXENVIF_FRONTEND_STATISTICS;

#define XENVIF_FRONTEND_MAXIMUM_HASH_MAPPING_SIZE   128

typedef struct _XENVIF_FRONTEND_HASH {
    XENVIF_PACKET_HASH_ALGORITHM    Algorithm;
    ULONG                           Flags;
    UCHAR                           Key[XENVIF_VIF_HASH_KEY_SIZE];
    ULONG                           Mapping[XENVIF_FRONTEND_MAXIMUM_HASH_MAPPING_SIZE];
    ULONG                           Size;
} XENVIF_FRONTEND_HASH, *PXENVIF_FRONTEND_HASH;

typedef struct _XENVIF_ADDRESS {
    SOCKADDR_INET               Address;
    UINT8                       Prefix;
} XENVIF_ADDRESS, *PXENVIF_ADDRESS;

struct _XENVIF_FRONTEND {
    PXENVIF_PDO                 Pdo;
    PCHAR                       Path;
    PCHAR                       Prefix;
    XENVIF_FRONTEND_STATE       State;
    BOOLEAN                     Online;
    KSPIN_LOCK                  Lock;
    PXENVIF_THREAD              EjectThread;
    KEVENT                      EjectEvent;
    PXENVIF_THREAD              ReclaimThread;

    PCHAR                       BackendPath;
    USHORT                      BackendDomain;
    ULONG                       MaxQueues;
    ULONG                       NumQueues;
    BOOLEAN                     Split;
    ULONG                       DisableToeplitz;

    PXENVIF_MAC                 Mac;
    PXENVIF_RECEIVER            Receiver;
    PXENVIF_TRANSMITTER         Transmitter;
    PXENVIF_CONTROLLER          Controller;

    XENBUS_DEBUG_INTERFACE      DebugInterface;
    XENBUS_SUSPEND_INTERFACE    SuspendInterface;
    XENBUS_STORE_INTERFACE      StoreInterface;

    PXENBUS_SUSPEND_CALLBACK    SuspendCallbackEarly;
    PXENBUS_SUSPEND_CALLBACK    SuspendCallbackLate;
    PXENBUS_DEBUG_CALLBACK      DebugCallback;
    PXENBUS_STORE_WATCH         Watch;

    PXENVIF_FRONTEND_STATISTICS Statistics;
    ULONG                       StatisticsCount;

    PXENVIF_THREAD              MibThread;
    CHAR                        Alias[IF_MAX_STRING_SIZE + 1];
    NET_IFINDEX                 InterfaceIndex;
    PXENVIF_ADDRESS             AddressTable;
    ULONG                       AddressCount;

    XENVIF_FRONTEND_HASH        Hash;
};

static const PCHAR
FrontendStateName(
    _In_ XENVIF_FRONTEND_STATE  State
    )
{
#define _STATE_NAME(_State)     \
    case  FRONTEND_ ## _State:  \
        return #_State;

    switch (State) {
    _STATE_NAME(UNKNOWN);
    _STATE_NAME(CLOSED);
    _STATE_NAME(PREPARED);
    _STATE_NAME(CONNECTED);
    _STATE_NAME(POISONED);
    _STATE_NAME(ENABLED);
    default:
        break;
    }

    return "INVALID";

#undef  _STATE_NAME
}

#define FRONTEND_POOL    'NORF'

static FORCEINLINE PVOID
__FrontendAllocate(
    _In_ ULONG  Length
    )
{
    return __AllocatePoolWithTag(NonPagedPool, Length, FRONTEND_POOL);
}

static FORCEINLINE VOID
__FrontendFree(
    _In_ PVOID  Buffer
    )
{
    __FreePoolWithTag(Buffer, FRONTEND_POOL);
}

static FORCEINLINE PXENVIF_PDO
__FrontendGetPdo(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return Frontend->Pdo;
}

PXENVIF_PDO
FrontendGetPdo(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendGetPdo(Frontend);
}

static FORCEINLINE PCHAR
__FrontendGetPath(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return Frontend->Path;
}

PCHAR
FrontendGetPath(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendGetPath(Frontend);
}

static FORCEINLINE PCHAR
__FrontendGetPrefix(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return Frontend->Prefix;
}

PCHAR
FrontendGetPrefix(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendGetPrefix(Frontend);
}

static FORCEINLINE PCHAR
__FrontendGetBackendPath(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return Frontend->BackendPath;
}

PCHAR
FrontendGetBackendPath(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendGetBackendPath(Frontend);
}

static FORCEINLINE USHORT
__FrontendGetBackendDomain(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return Frontend->BackendDomain;
}

USHORT
FrontendGetBackendDomain(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendGetBackendDomain(Frontend);
}

static VOID
FrontendSetMaxQueues(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    HANDLE                  ParametersKey;
    ULONG                   FrontendMaxQueues;
    NTSTATUS                status;

    Frontend->MaxQueues = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);

    ParametersKey = DriverGetParametersKey();

    status = RegistryQueryDwordValue(ParametersKey,
                                     "FrontendMaxQueues",
                                     &FrontendMaxQueues);
    if (NT_SUCCESS(status) && FrontendMaxQueues < Frontend->MaxQueues)
        Frontend->MaxQueues = FrontendMaxQueues;

    if (Frontend->MaxQueues == 0)
        Frontend->MaxQueues = 1;

    Info("%s: %u\n", __FrontendGetPath(Frontend), Frontend->MaxQueues);
}

static FORCEINLINE ULONG
__FrontendGetMaxQueues(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    ASSERT(Frontend->MaxQueues != 0);
    return Frontend->MaxQueues;
}

ULONG
FrontendGetMaxQueues(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendGetMaxQueues(Frontend);
}

PCHAR
FrontendFormatPath(
    _In_ PXENVIF_FRONTEND   Frontend,
    _In_ ULONG              Index
    )
{
    ULONG                   Length;
    PCHAR                   Path;
    NTSTATUS                status;

    Length = (ULONG)(strlen(__FrontendGetPath(Frontend)) +
                     strlen("/queue-XXX") +
                     1) * sizeof (CHAR);

    Path = __FrontendAllocate(Length);
    if (Path == NULL)
        goto fail1;

    status = RtlStringCbPrintfA(Path,
                                Length,
                                "%s/queue-%u",
                                __FrontendGetPath(Frontend),
                                Index);
    if (!NT_SUCCESS(status))
        goto fail2;

    return Path;

fail2:
    __FrontendFree(Path);

fail1:
    return NULL;
}

VOID
FrontendFreePath(
    _In_ PXENVIF_FRONTEND   Frontend,
    _In_ PSTR               Path
    )
{
    UNREFERENCED_PARAMETER(Frontend);

    __FrontendFree(Path);
}

#define DEFINE_FRONTEND_GET_FUNCTION(_Function, _Type)  \
static FORCEINLINE _Type                                \
__FrontendGet ## _Function(                             \
    _In_  PXENVIF_FRONTEND    Frontend                    \
    )                                                   \
{                                                       \
    return Frontend-> ## _Function;                     \
}                                                       \
                                                        \
_Type                                                   \
FrontendGet ## _Function(                               \
    _In_ PXENVIF_FRONTEND    Frontend                   \
    )                                                   \
{                                                       \
    return __FrontendGet ## _Function ## (Frontend);    \
}

DEFINE_FRONTEND_GET_FUNCTION(Mac, PXENVIF_MAC)
DEFINE_FRONTEND_GET_FUNCTION(Receiver, PXENVIF_RECEIVER)
DEFINE_FRONTEND_GET_FUNCTION(Transmitter, PXENVIF_TRANSMITTER)
DEFINE_FRONTEND_GET_FUNCTION(Controller, PXENVIF_CONTROLLER)

static BOOLEAN
FrontendIsOnline(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return Frontend->Online;
}

static BOOLEAN
FrontendIsBackendOnline(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    PCHAR                   Buffer;
    BOOLEAN                 Online;
    NTSTATUS                status;

    status = XENBUS_STORE(Read,
                          &Frontend->StoreInterface,
                          NULL,
                          __FrontendGetBackendPath(Frontend),
                          "online",
                          &Buffer);
    if (!NT_SUCCESS(status)) {
        Online = FALSE;
    } else {
        Online = (BOOLEAN)strtol(Buffer, NULL, 2);

        XENBUS_STORE(Free,
                     &Frontend->StoreInterface,
                     Buffer);
    }

    return Online;
}

_IRQL_requires_(PASSIVE_LEVEL)
static DECLSPEC_NOINLINE NTSTATUS
FrontendEject(
    _In_ PXENVIF_THREAD Self,
    _In_ PVOID          Context
    )
{
    PXENVIF_FRONTEND    Frontend = Context;
    PKEVENT             Event;

    Trace("%s: ====>\n", __FrontendGetPath(Frontend));

    Event = ThreadGetEvent(Self);

    for (;;) {
        KIRQL       Irql;

        KeWaitForSingleObject(Event,
                              Executive,
                              KernelMode,
                              FALSE,
                              NULL);
        KeClearEvent(Event);

        if (ThreadIsAlerted(Self)) {
            Trace("alerted\n");
            break;
        }

        Trace("awake\n");

        KeAcquireSpinLock(&Frontend->Lock, &Irql);

        // It is not safe to use interfaces before this point
        if (Frontend->State == FRONTEND_UNKNOWN ||
            Frontend->State == FRONTEND_CLOSED)
            goto loop;

        if (!FrontendIsOnline(Frontend))
            goto loop;

        if (!FrontendIsBackendOnline(Frontend))
            PdoRequestEject(__FrontendGetPdo(Frontend));

loop:
        KeReleaseSpinLock(&Frontend->Lock, Irql);

        KeSetEvent(&Frontend->EjectEvent, IO_NO_INCREMENT, FALSE);
    }

    KeSetEvent(&Frontend->EjectEvent, IO_NO_INCREMENT, FALSE);

    Trace("%s: <====\n", __FrontendGetPath(Frontend));

    return STATUS_SUCCESS;
}

VOID
FrontendEjectFailed(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    KIRQL                   Irql;
    ULONG                   Length;
    PCHAR                   Path;
    NTSTATUS                status;

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    Info("%s: device eject failed\n", __FrontendGetPath(Frontend));

    Length = sizeof ("error/") + (ULONG)strlen(__FrontendGetPath(Frontend));
    Path = __FrontendAllocate(Length);

    status = STATUS_NO_MEMORY;
    if (Path == NULL)
        goto fail1;

    status = RtlStringCbPrintfA(Path, 
                                Length,
                                "error/%s", 
                                __FrontendGetPath(Frontend));
    if (!NT_SUCCESS(status))
        goto fail2;

    (VOID) XENBUS_STORE(Printf,
                        &Frontend->StoreInterface,
                        NULL,
                        Path,
                        "error",
                        "UNPLUG FAILED: device is still in use");

    __FrontendFree(Path);

    KeReleaseSpinLock(&Frontend->Lock, Irql);
    return;

fail2:
    Error("fail2\n");

    __FrontendFree(Path);

fail1:
    Error("fail1 (%08x)\n", status);

    KeReleaseSpinLock(&Frontend->Lock, Irql);
}

static NTSTATUS
FrontendProcessInterfaceTable(
    _Out_ PXENVIF_FRONTEND  Frontend,
    _In_ PMIB_IF_TABLE2     Table
    )
{
    ETHERNET_ADDRESS        PermanentPhysicalAddress;
    ULONG                   Index;
    PMIB_IF_ROW2            Row;
    NTSTATUS                status;

    MacQueryPermanentAddress(__FrontendGetMac(Frontend),
                             &PermanentPhysicalAddress);

    for (Index = 0; Index < Table->NumEntries; Index++) {
        Row = &Table->Table[Index];

        if (!Row->InterfaceAndOperStatusFlags.ConnectorPresent)
            continue;

        if (Row->PhysicalAddressLength != sizeof (ETHERNET_ADDRESS))
            continue;

        if (memcmp(Row->PermanentPhysicalAddress,
                   &PermanentPhysicalAddress,
                   sizeof (ETHERNET_ADDRESS)) != 0)
            continue;

        if (Row->OperStatus != IfOperStatusUp)
            continue;

        goto found;
    }

    return STATUS_UNSUCCESSFUL;

found:
    Frontend->InterfaceIndex = Row->InterfaceIndex;

    status = RtlStringCbPrintfA(Frontend->Alias,
                                sizeof (Frontend->Alias),
                                "%ws",
                                Row->Alias);
    ASSERT(NT_SUCCESS(status));

    return STATUS_SUCCESS;
}

static NTSTATUS
FrontendInsertAddress(
    _Out_ PXENVIF_FRONTEND      Frontend,
    _In_ const SOCKADDR_INET    *Address,
    _In_ UINT8                  Prefix
    )
{
    ULONG                       Index;
    PXENVIF_ADDRESS             Table;
    NTSTATUS                    status;

    Trace("====>\n");

    for (Index = 0; Index < Frontend->AddressCount; Index++) {
        PXENVIF_ADDRESS     Entry = &Frontend->AddressTable[Index];

        if (Entry->Address.si_family != Address->si_family)
            continue;

        if (Address->si_family == AF_INET) {
            if (RtlEqualMemory(&Address->Ipv4.sin_addr.s_addr,
                               &Entry->Address.Ipv4.sin_addr.s_addr,
                                 IPV4_ADDRESS_LENGTH) &&
                Prefix == Entry->Prefix)
                goto done;
        } else {
            ASSERT3U(Address->si_family, ==, AF_INET6);

            if (RtlEqualMemory(&Address->Ipv6.sin6_addr.s6_addr,
                               &Entry->Address.Ipv6.sin6_addr.s6_addr,
                               IPV6_ADDRESS_LENGTH) &&
                Prefix == Entry->Prefix)
                goto done;
        }
    }

    // We have an address we've not seen before so grow the table
    Table = __FrontendAllocate(sizeof (XENVIF_ADDRESS) * (Frontend->AddressCount + 1));

    status = STATUS_NO_MEMORY;
    if (Table == NULL)
        goto fail1;

    RtlCopyMemory(Table,
                  Frontend->AddressTable,
                  sizeof (XENVIF_ADDRESS) * Frontend->AddressCount);

    if (Frontend->AddressCount != 0)
        __FrontendFree(Frontend->AddressTable);

    Table[Frontend->AddressCount++] = (XENVIF_ADDRESS){ *Address, Prefix };
    Frontend->AddressTable = Table;

done:
    Trace("<====\n");

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

static NTSTATUS
FrontendProcessAddressTable(
    _Out_ PXENVIF_FRONTEND              Frontend,
    _In_ PMIB_UNICASTIPADDRESS_TABLE    Table
    )
{
    ULONG                               Index;
    NTSTATUS                            status;

    UNREFERENCED_PARAMETER(Frontend);

    if (Frontend->AddressCount != 0) {
        __FrontendFree(Frontend->AddressTable);

        Frontend->AddressTable = NULL;
        Frontend->AddressCount = 0;
    }

    for (Index = 0; Index < Table->NumEntries; Index++) {
        PMIB_UNICASTIPADDRESS_ROW   Row = &Table->Table[Index];

        if (Row->InterfaceIndex != Frontend->InterfaceIndex)
            continue;

        if (Row->Address.si_family != AF_INET &&
            Row->Address.si_family != AF_INET6)
            continue;

        status = FrontendInsertAddress(Frontend,
                                       &Row->Address,
                                       Row->OnLinkPrefixLength);
        if (!NT_SUCCESS(status))
            goto fail1;
    }

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

static NTSTATUS
FrontendDumpAlias(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    NTSTATUS                status;

    status = XENBUS_STORE(Remove,
                          &Frontend->StoreInterface,
                          NULL,
                          __FrontendGetPrefix(Frontend),
                          "name");
    if (!NT_SUCCESS(status) &&
        status != STATUS_OBJECT_NAME_NOT_FOUND)
        goto fail1;

    status = XENBUS_STORE(Printf,
                          &Frontend->StoreInterface,
                          NULL,
                          __FrontendGetPrefix(Frontend),
                          "name",
                          "%s",
                          Frontend->Alias);
    if (!NT_SUCCESS(status))
        goto fail2;

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

static NTSTATUS
FrontendDumpIPv4Address(
    _In_ PXENVIF_FRONTEND           Frontend,
    _In_ PXENBUS_STORE_TRANSACTION  Transaction,
    _In_ ULONG                      AddressIndex,
    _In_ PXENVIF_ADDRESS            Entry
    )
{
    CHAR                            Node[sizeof ("ipv4/XXXXXXXXXX/prefix")];
    PIN_ADDR                        Address;
    NTSTATUS                        status;

    Address = &Entry->Address.Ipv4.sin_addr;

    status = RtlStringCbPrintfA(Node,
                                sizeof (Node),
                                "ipv4/%u",
                                AddressIndex);
    if (!NT_SUCCESS(status))
        return status;

    status = XENBUS_STORE(Printf,
                          &Frontend->StoreInterface,
                          Transaction,
                          __FrontendGetPrefix(Frontend),
                          Node,
                          "%u.%u.%u.%u",
                          Address->S_un.S_un_b.s_b1,
                          Address->S_un.S_un_b.s_b2,
                          Address->S_un.S_un_b.s_b3,
                          Address->S_un.S_un_b.s_b4);
    if (!NT_SUCCESS(status))
        return status;

    if (Entry->Prefix > 32)
        return STATUS_SUCCESS;

    status = RtlStringCbPrintfA(Node,
                                sizeof (Node),
                                "ipv4/%u/prefix",
                                AddressIndex);
    if (!NT_SUCCESS(status))
        return status;

    status = XENBUS_STORE(Printf,
                          &Frontend->StoreInterface,
                          Transaction,
                          __FrontendGetPrefix(Frontend),
                          Node,
                          "%hhu",
                          Entry->Prefix);
    if (!NT_SUCCESS(status))
        return status;

    return STATUS_SUCCESS;
}

static NTSTATUS
FrontendDumpIPv6Address(
    _In_ PXENVIF_FRONTEND           Frontend,
    _In_ PXENBUS_STORE_TRANSACTION  Transaction,
    _In_ ULONG                      AddressIndex,
    _In_ PXENVIF_ADDRESS            Entry
    )
{
    CHAR                            Node[sizeof ("ipv6/XXXXXXXXXX/prefix")];
    ULONG                           Index;
    ULONG                           Count;
    ULONG                           ZeroIndex;
    ULONG                           ZeroCount;
    PIN6_ADDR                       Address;
    NTSTATUS                        status;

    Address = &Entry->Address.Ipv6.sin6_addr;

    status = RtlStringCbPrintfA(Node,
                                sizeof (Node),
                                "ipv6/%u",
                                AddressIndex);
    if (!NT_SUCCESS(status))
        return status;

    Count = ZeroIndex = ZeroCount = 0;
    for (Index = 0; Index < 8; Index++) {
        if (Address->u.Word[Index] == 0)
            Count++;
        else
            Count = 0;

        if (Count > ZeroCount) {
            ZeroIndex = 1 + Index - Count;
            ZeroCount = Count;
        }
    }

    if (ZeroCount > 1) {
        CHAR                        Parts[8][sizeof(":XXXX")] = { 0 };

        for (Index = 0; Index < 8; Index++) {
            // Consecutive 0s are collapsed into a single semicolon, so that
            // appending :xxxx segments would work naturally.
            // Compensate for the missing appended semicolon if the last word
            // was also collapsed.
            if (Index == ZeroIndex ||
                (Index == 7 && ZeroIndex + ZeroCount == 8)) {
                Parts[Index][0] = ':';
                Parts[Index][1] = '\0';
            } else if (Index > ZeroIndex && Index < ZeroIndex + ZeroCount) {
                Parts[Index][0] = '\0';
            } else {
                status = RtlStringCchPrintfA(Parts[Index],
                                             sizeof(Parts[Index]),
                                             Index == 0 ? "%hx" : ":%hx",
                                             NTOHS(Address->u.Word[Index]));
                if (!NT_SUCCESS(status))
                    return status;
            }
        }

        status = XENBUS_STORE(Printf,
                              &Frontend->StoreInterface,
                              Transaction,
                              __FrontendGetPrefix(Frontend),
                              Node,
                              "%s%s%s%s%s%s%s%s",
                              Parts[0],
                              Parts[1],
                              Parts[2],
                              Parts[3],
                              Parts[4],
                              Parts[5],
                              Parts[6],
                              Parts[7]);
    } else {
        status = XENBUS_STORE(Printf,
                              &Frontend->StoreInterface,
                              Transaction,
                              __FrontendGetPrefix(Frontend),
                              Node,
                              "%hx:%hx:%hx:%hx:%hx:%hx:%hx:%hx",
                              NTOHS(Address->u.Word[0]),
                              NTOHS(Address->u.Word[1]),
                              NTOHS(Address->u.Word[2]),
                              NTOHS(Address->u.Word[3]),
                              NTOHS(Address->u.Word[4]),
                              NTOHS(Address->u.Word[5]),
                              NTOHS(Address->u.Word[6]),
                              NTOHS(Address->u.Word[7]));
    }
    if (!NT_SUCCESS(status))
        return status;

    if (Entry->Prefix > 128)
        return STATUS_SUCCESS;

    status = RtlStringCbPrintfA(Node,
                                sizeof (Node),
                                "ipv6/%u/prefix",
                                AddressIndex);
    if (!NT_SUCCESS(status))
        return status;

    status = XENBUS_STORE(Printf,
                          &Frontend->StoreInterface,
                          Transaction,
                          __FrontendGetPrefix(Frontend),
                          Node,
                          "%hhu",
                          Entry->Prefix);
    if (!NT_SUCCESS(status))
        return status;

    return STATUS_SUCCESS;
}

static NTSTATUS
FrontendDumpAddressTable(
    _In_ PXENVIF_FRONTEND       Frontend
    )
{
    PXENBUS_STORE_TRANSACTION   Transaction;
    ULONG                       Index;
    ULONG                       IpVersion4Count;
    ULONG                       IpVersion6Count;
    NTSTATUS                    status;

    Trace("====>\n");

    status = XENBUS_STORE(TransactionStart,
                          &Frontend->StoreInterface,
                          &Transaction);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = XENBUS_STORE(Remove,
                          &Frontend->StoreInterface,
                          Transaction,
                          __FrontendGetPrefix(Frontend),
                          "ipv4");
    if (!NT_SUCCESS(status) &&
        status != STATUS_OBJECT_NAME_NOT_FOUND)
        goto fail2;

    status = XENBUS_STORE(Remove,
                          &Frontend->StoreInterface,
                          Transaction,
                          __FrontendGetPrefix(Frontend),
                          "ipv6");
    if (!NT_SUCCESS(status) &&
        status != STATUS_OBJECT_NAME_NOT_FOUND)
        goto fail3;

    IpVersion4Count = 0;
    IpVersion6Count = 0;

    for (Index = 0; Index < Frontend->AddressCount; Index++) {
        PXENVIF_ADDRESS     Entry = &Frontend->AddressTable[Index];

        switch (Entry->Address.si_family) {
        case AF_INET: {
            status = FrontendDumpIPv4Address(Frontend,
                                             Transaction,
                                             IpVersion4Count,
                                             Entry);
            if (!NT_SUCCESS(status))
                goto fail4;

            IpVersion4Count++;
            break;
        }
        case AF_INET6: {
            status = FrontendDumpIPv6Address(Frontend,
                                             Transaction,
                                             IpVersion6Count,
                                             Entry);
            if (!NT_SUCCESS(status))
                goto fail4;

            IpVersion6Count++;
            break;
        }
        default:
            break;
        }
    }

    status = XENBUS_STORE(TransactionEnd,
                          &Frontend->StoreInterface,
                          Transaction,
                          TRUE);

    Trace("<====\n");

    return status;

fail4:
    Error("fail4\n");

fail3:
    Error("fail3\n");

fail2:
    Error("fail2\n");

    (VOID) XENBUS_STORE(TransactionEnd,
                        &Frontend->StoreInterface,
                        Transaction,
                        FALSE);

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

static VOID
FrontendIpAddressChange(
    _In_ PVOID                          Context,
    _In_opt_ PMIB_UNICASTIPADDRESS_ROW  Row,
    _In_ MIB_NOTIFICATION_TYPE          NotificationType
    )
{
    PXENVIF_FRONTEND                    Frontend = Context;

    UNREFERENCED_PARAMETER(Row);
    UNREFERENCED_PARAMETER(NotificationType);

    ThreadWake(Frontend->MibThread);
}

_IRQL_requires_(PASSIVE_LEVEL)
static DECLSPEC_NOINLINE NTSTATUS
FrontendMib(
    _In_ PXENVIF_THREAD Self,
    _In_ PVOID          Context
    )
{
    PXENVIF_FRONTEND    Frontend = Context;
    PKEVENT             Event;
    NTSTATUS            (*__GetIfTable2)(PMIB_IF_TABLE2 *);
    NTSTATUS            (*__NotifyUnicastIpAddressChange)(ADDRESS_FAMILY,
                                                          PUNICAST_IPADDRESS_CHANGE_CALLBACK,
                                                          PVOID,    
                                                          BOOLEAN,
                                                          HANDLE *);
    NTSTATUS            (*__GetUnicastIpAddressTable)(ADDRESS_FAMILY,
                                                      PMIB_UNICASTIPADDRESS_TABLE *);

    VOID                (*__FreeMibTable)(PVOID);
    NTSTATUS            (*__CancelMibChangeNotify2)(HANDLE);
    HANDLE              Handle;
    NTSTATUS            status;

    Trace("====>\n");

    status = LinkGetRoutineAddress("netio.sys",
                                   "GetIfTable2",
                                   (PVOID *)&__GetIfTable2);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = LinkGetRoutineAddress("netio.sys",
                                   "NotifyUnicastIpAddressChange",
                                   (PVOID *)&__NotifyUnicastIpAddressChange);
    if (!NT_SUCCESS(status))
        goto fail2;

    status = LinkGetRoutineAddress("netio.sys",
                                   "GetUnicastIpAddressTable",
                                   (PVOID *)&__GetUnicastIpAddressTable);
    if (!NT_SUCCESS(status))
        goto fail3;

    status = LinkGetRoutineAddress("netio.sys",
                                   "FreeMibTable",
                                   (PVOID *)&__FreeMibTable);
    if (!NT_SUCCESS(status))
        goto fail4;

    status = LinkGetRoutineAddress("netio.sys",
                                   "CancelMibChangeNotify2",
                                   (PVOID *)&__CancelMibChangeNotify2);
    if (!NT_SUCCESS(status))
        goto fail5;

    status = __NotifyUnicastIpAddressChange(AF_UNSPEC,
                                            FrontendIpAddressChange,
                                            Frontend,
                                            TRUE,
                                            &Handle);
    if (!NT_SUCCESS(status))
        goto fail6;

    Event = ThreadGetEvent(Self);

    for (;;) { 
        PMIB_IF_TABLE2              IfTable;
        PMIB_UNICASTIPADDRESS_TABLE UnicastIpAddressTable;
        KIRQL                       Irql;

        Trace("waiting...\n");

        (VOID) KeWaitForSingleObject(Event,
                                     Executive,
                                     KernelMode,
                                     FALSE,
                                     NULL);
        KeClearEvent(Event);

        if (ThreadIsAlerted(Self)) {
            Trace("alerted\n");
            break;
        }

        Trace("awake\n");

        IfTable = NULL;
        UnicastIpAddressTable = NULL;

        status = __GetIfTable2(&IfTable);
        if (!NT_SUCCESS(status))
            goto loop;

        status = FrontendProcessInterfaceTable(Frontend,
                                               IfTable);
        if (!NT_SUCCESS(status))
            goto loop;

        status = __GetUnicastIpAddressTable(AF_UNSPEC,
                                            &UnicastIpAddressTable);
        if (!NT_SUCCESS(status))
            goto loop;

        status = FrontendProcessAddressTable(Frontend,
                                             UnicastIpAddressTable);
        if (!NT_SUCCESS(status))
            goto loop;

        KeAcquireSpinLock(&Frontend->Lock, &Irql);

        if (Frontend->State == FRONTEND_CONNECTED ||
            Frontend->State == FRONTEND_ENABLED) {
            (VOID) FrontendDumpAlias(Frontend);
            (VOID) FrontendDumpAddressTable(Frontend);
        }

        KeReleaseSpinLock(&Frontend->Lock, Irql);

loop:
        if (UnicastIpAddressTable != NULL)
            __FreeMibTable(UnicastIpAddressTable);

        if (IfTable != NULL)
            __FreeMibTable(IfTable);
    }

    if (Frontend->AddressCount != 0) {
        __FrontendFree(Frontend->AddressTable);

        Frontend->AddressTable = NULL;
        Frontend->AddressCount = 0;
    }

    status = __CancelMibChangeNotify2(Handle);
    ASSERT(NT_SUCCESS(status));

    Trace("<====\n");

    return STATUS_SUCCESS;

fail6:
    Error("fail6\n");

fail5:
    Error("fail5\n");

fail4:
    Error("fail4\n");

fail3:
    Error("fail3\n");

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendSetMulticastAddresses(
    _In_ PXENVIF_FRONTEND               Frontend,
    _In_reads_(Count) PETHERNET_ADDRESS Address,
    _In_ ULONG                          Count
    )
{
    PXENVIF_TRANSMITTER                 Transmitter;
    PXENVIF_MAC                         Mac;
    KIRQL                               Irql;
    PETHERNET_ADDRESS                   MulticastAddress;
    ULONG                               MulticastCount;
    ULONG                               MulticastIndex;
    ULONG                               Index;
    BOOLEAN                             Change;
    NTSTATUS                            status;

    Transmitter = FrontendGetTransmitter(Frontend);
    Mac = FrontendGetMac(Frontend);

    KeRaiseIrql(DISPATCH_LEVEL, &Irql);

    status = MacQueryMulticastAddresses(Mac, NULL, &MulticastCount);
    ASSERT3U(status, ==, STATUS_BUFFER_OVERFLOW);

    if (MulticastCount != 0) {
        MulticastAddress = __FrontendAllocate(sizeof (ETHERNET_ADDRESS) *
                                              MulticastCount);

        status = STATUS_NO_MEMORY;
        if (MulticastAddress == NULL)
            goto fail1;

        status = MacQueryMulticastAddresses(Mac,
                                            MulticastAddress,
                                            &MulticastCount);
        if (!NT_SUCCESS(status))
            goto fail2;
    } else
        MulticastAddress = NULL;

    Change = FALSE;
    for (Index = 0; Index < Count; Index++) {
        BOOLEAN Found;

        ASSERT(Address[Index].Byte[0] & 0x01);

        Found = FALSE;

        // If the multicast address has already been added and it
        // appears in the updated list then we don't want to remove it.
        for (MulticastIndex = 0;
             MulticastIndex < MulticastCount;
             MulticastIndex++) {
            if (RtlEqualMemory(&Address[Index],
                               &MulticastAddress[MulticastIndex],
                               ETHERNET_ADDRESS_LENGTH)) {
                Found = TRUE;
                RtlZeroMemory(&MulticastAddress[MulticastIndex],
                              ETHERNET_ADDRESS_LENGTH);
                break;
            }
        }

        if (!Found) {
            (VOID) MacAddMulticastAddress(Mac, &Address[Index]);
            (VOID) TransmitterQueueMulticastControl(Transmitter,
                                                    &Address[Index],
                                                    TRUE);
            Change = TRUE;
        }
    }

    // Walk the multicast list removing any addresses not in the
    // updated list
    for (MulticastIndex = 0;
         MulticastIndex < MulticastCount;
         MulticastIndex++) {
        if (!(MulticastAddress[MulticastIndex].Byte[0] & 0x01))
            continue;

        (VOID) TransmitterQueueMulticastControl(Transmitter,
                                                &MulticastAddress[MulticastIndex],
                                                FALSE);
        (VOID) MacRemoveMulticastAddress(Mac,
                                         &MulticastAddress[MulticastIndex]);
        Change = TRUE;
    }

    if (MulticastAddress != NULL)
        __FrontendFree(MulticastAddress);

    if (Change)
        (VOID) MacDumpAddressTable(Mac);

    KeLowerIrql(Irql);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

    __FrontendFree(MulticastAddress);

fail1:
    Error("fail1 (%08x)\n", status);

    KeLowerIrql(Irql);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
static NTSTATUS
FrontendNotifyMulticastAddresses(
    _In_ PXENVIF_FRONTEND   Frontend,
    _In_ BOOLEAN            Add
    )
{
    PXENVIF_TRANSMITTER     Transmitter;
    PXENVIF_MAC             Mac;
    PETHERNET_ADDRESS       Address;
    ULONG                   Count;
    ULONG                   Index;
    NTSTATUS                status;

    Transmitter = FrontendGetTransmitter(Frontend);
    Mac = FrontendGetMac(Frontend);

    status = MacQueryMulticastAddresses(Mac, NULL, &Count);
    ASSERT3U(status, ==, STATUS_BUFFER_OVERFLOW);

    if (Count != 0) {
        Address = __FrontendAllocate(sizeof (ETHERNET_ADDRESS) *
                                     Count);

        status = STATUS_NO_MEMORY;
        if (Address == NULL)
            goto fail1;

        status = MacQueryMulticastAddresses(Mac, Address, &Count);
        if (!NT_SUCCESS(status))
            goto fail2;
    } else
        Address = NULL;

    for (Index = 0; Index < Count; Index++)
        (VOID) TransmitterQueueMulticastControl(Transmitter,
                                                &Address[Index],
                                                Add);

    if (Address != NULL)
        __FrontendFree(Address);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

    __FrontendFree(Address);

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendSetFilterLevel(
    _In_ PXENVIF_FRONTEND           Frontend,
    _In_ ETHERNET_ADDRESS_TYPE      Type,
    _In_ XENVIF_MAC_FILTER_LEVEL    Level
    )
{
    PXENVIF_MAC                     Mac;
    KIRQL                           Irql;
    NTSTATUS                        status;

    Mac = FrontendGetMac(Frontend);

    KeRaiseIrql(DISPATCH_LEVEL, &Irql);

    status = MacSetFilterLevel(Mac, Type, Level);
    if (!NT_SUCCESS(status))
        goto fail1;

    if (Type == ETHERNET_ADDRESS_MULTICAST) {
        PXENVIF_TRANSMITTER Transmitter;
        BOOLEAN             Enabled;

        Transmitter = FrontendGetTransmitter(Frontend);
        Enabled = (Level != XENVIF_MAC_FILTER_ALL) ? TRUE : FALSE;

        (VOID) TransmitterRequestMulticastControl(Transmitter, Enabled);
    }

    KeLowerIrql(Irql);

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    KeLowerIrql(Irql);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
FrontendAdvertiseIpAddresses(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    PXENVIF_TRANSMITTER     Transmitter;
    KIRQL                   Irql;
    ULONG                   Index;

    Transmitter = FrontendGetTransmitter(Frontend);

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    for (Index = 0; Index < Frontend->AddressCount; Index++) {
        PXENVIF_ADDRESS     Entry = &Frontend->AddressTable[Index];

        switch (Entry->Address.si_family) {
        case AF_INET: {
            IPV4_ADDRESS    Address;

            RtlCopyMemory(Address.Byte,
                          &Entry->Address.Ipv4.sin_addr.s_addr,
                          IPV4_ADDRESS_LENGTH);

            TransmitterQueueArp(Transmitter, &Address);
            break;
        }
        case AF_INET6: {
            IPV6_ADDRESS    Address;

            RtlCopyMemory(Address.Byte,
                          &Entry->Address.Ipv6.sin6_addr.s6_addr,
                          IPV6_ADDRESS_LENGTH);

            TransmitterQueueNeighbourAdvertisement(Transmitter, &Address);
            break;
        }
        default:
            ASSERT(FALSE);
        }
    }

    KeReleaseSpinLock(&Frontend->Lock, Irql);
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendSetOnline(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    Trace("====>\n");

    Frontend->Online = TRUE;

    Trace("<====\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendSetOffline(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    Trace("====>\n");

    Frontend->Online = FALSE;
    PdoRequestEject(__FrontendGetPdo(Frontend));

    Trace("<====\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendSetXenbusState(
    _Out_ PXENVIF_FRONTEND  Frontend,
    _In_ XenbusState        State
    )
{
    BOOLEAN                 Online;

    Trace("%s: ====> %s\n",
          __FrontendGetPath(Frontend),
          XenbusStateName(State));

    ASSERT(FrontendIsOnline(Frontend));

    Online = FrontendIsBackendOnline(Frontend);

    (VOID) XENBUS_STORE(Printf,
                        &Frontend->StoreInterface,
                        NULL,
                        __FrontendGetPath(Frontend),
                        "state",
                        "%u",
                        State);

    if (State == XenbusStateClosed && !Online)
        FrontendSetOffline(Frontend);

    Trace("%s: <==== %s\n",
          __FrontendGetPath(Frontend),
          XenbusStateName(State));
}

_IRQL_requires_(DISPATCH_LEVEL)
static NTSTATUS
FrontendAcquireBackend(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    PCHAR                   Buffer;
    NTSTATUS                status;

    Trace("=====>\n");

    status = XENBUS_STORE(Read,
                          &Frontend->StoreInterface,
                          NULL,
                          __FrontendGetPath(Frontend),
                          "backend",
                          &Buffer);
    if (!NT_SUCCESS(status))
        goto fail1;

    Frontend->BackendPath = Buffer;

    status = XENBUS_STORE(Read,
                          &Frontend->StoreInterface,
                          NULL,
                          __FrontendGetPath(Frontend),
                          "backend-id",
                          &Buffer);
    if (!NT_SUCCESS(status)) {
        Frontend->BackendDomain = 0;
    } else {
        Frontend->BackendDomain = (USHORT)strtol(Buffer, NULL, 10);

        XENBUS_STORE(Free,
                     &Frontend->StoreInterface,
                     Buffer);
    }

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    Trace("<====\n");
    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendWaitForBackendXenbusStateChange(
    _In_ PXENVIF_FRONTEND       Frontend,
    _Inout_ XenbusState         *State
    )
{
    KEVENT                      Event;
    PXENBUS_STORE_WATCH         Watch;
    LARGE_INTEGER               Start;
    ULONGLONG                   TimeDelta;
    LARGE_INTEGER               Timeout;
    XenbusState                 Old = *State;
    NTSTATUS                    status;
    const ULONGLONG             TotalTimeout = 120000;

    Trace("%s: ====> %s\n",
          __FrontendGetBackendPath(Frontend),
          XenbusStateName(*State));

    ASSERT(FrontendIsOnline(Frontend));

    KeInitializeEvent(&Event, NotificationEvent, FALSE);

    status = XENBUS_STORE(WatchAdd,
                          &Frontend->StoreInterface,
                          __FrontendGetBackendPath(Frontend),
                          "state",
                          &Event,
                          &Watch);
    if (!NT_SUCCESS(status))
        Watch = NULL;

    KeQuerySystemTime(&Start);
    TimeDelta = 0;

    Timeout.QuadPart = 0;

    while (*State == Old && TimeDelta < TotalTimeout) {
        PCHAR           Buffer;
        LARGE_INTEGER   Now;

        if (Watch != NULL) {
            ULONG   Attempt = 0;

            while (++Attempt < 1000) {
#pragma prefast(suppress:28121) // Timeout=0
                status = KeWaitForSingleObject(&Event,
                                               Executive,
                                               KernelMode,
                                               FALSE,
                                               &Timeout);
                if (status != STATUS_TIMEOUT)
                    break;

                // We are waiting for a watch event at DISPATCH_LEVEL so
                // it is our responsibility to poll the store ring.
                XENBUS_STORE(Poll,
                             &Frontend->StoreInterface);

                KeStallExecutionProcessor(1000);   // 1ms
            }

            KeClearEvent(&Event);
        }

        status = XENBUS_STORE(Read,
                              &Frontend->StoreInterface,
                              NULL,
                              __FrontendGetBackendPath(Frontend),
                              "state",
                              &Buffer);
        if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
            *State = XenbusStateUnknown;
            Trace("%s disappeared\n",
                  __FrontendGetBackendPath(Frontend));
            break;
        } else if (!NT_SUCCESS(status)) {
            *State = XenbusStateUnknown;
        } else {
            *State = (XenbusState)strtol(Buffer, NULL, 10);

            XENBUS_STORE(Free,
                         &Frontend->StoreInterface,
                         Buffer);
        }

        KeQuerySystemTime(&Now);

        TimeDelta = (Now.QuadPart - Start.QuadPart) / 10000ull;
    }

    if (TimeDelta >= TotalTimeout)
        Error("%s timed out waiting for backend state change\n", __FrontendGetBackendPath(Frontend));

    if (Watch != NULL)
        (VOID) XENBUS_STORE(WatchRemove,
                            &Frontend->StoreInterface,
                            Watch);

    Trace("%s: <==== (%s)\n",
          __FrontendGetBackendPath(Frontend),
          XenbusStateName(*State));
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendReleaseBackend(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    Trace("=====>\n");

    ASSERT(Frontend->BackendDomain != DOMID_INVALID);
    ASSERT(Frontend->BackendPath != NULL);

    Frontend->BackendDomain = DOMID_INVALID;

    XENBUS_STORE(Free,
                 &Frontend->StoreInterface,
                 Frontend->BackendPath);
    Frontend->BackendPath = NULL;

    Trace("<=====\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendClose(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    XenbusState             State;

    Trace("====>\n");

    ASSERT(Frontend->Watch != NULL);
    (VOID) XENBUS_STORE(WatchRemove,
                        &Frontend->StoreInterface,
                        Frontend->Watch);
    Frontend->Watch = NULL;

    State = XenbusStateUnknown;
    while (State != XenbusStateClosed) {
        if (!FrontendIsOnline(Frontend))
            break;

        FrontendWaitForBackendXenbusStateChange(Frontend,
                                                &State);

        switch (State) {
        case XenbusStateUnknown:
            FrontendSetOffline(Frontend);
            break;

        case XenbusStateConnected:
        case XenbusStateInitWait:
            FrontendSetXenbusState(Frontend,
                                   XenbusStateClosing);
            break;

        case XenbusStateClosing:
            FrontendSetXenbusState(Frontend,
                                   XenbusStateClosed);
            break;

        case XenbusStateClosed:
            break;

        default:
            ASSERT(FALSE);
            break;
        }
    }

    FrontendReleaseBackend(Frontend);

    (VOID) XENBUS_STORE(Remove,
                        &Frontend->StoreInterface,
                        NULL,
                        NULL,
                        __FrontendGetPrefix(Frontend));

    XENBUS_STORE(Release, &Frontend->StoreInterface);

    Trace("<====\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
static NTSTATUS
FrontendPrepare(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    XenbusState             State;
    NTSTATUS                status;

    Trace("====>\n");

    status = XENBUS_STORE(Acquire, &Frontend->StoreInterface);
    if (!NT_SUCCESS(status))
        goto fail1;

    FrontendSetOnline(Frontend);

    status = FrontendAcquireBackend(Frontend);
    if (!NT_SUCCESS(status))
        goto fail2;

    State = XenbusStateUnknown;
    while (State != XenbusStateInitWait) {
        if (!FrontendIsOnline(Frontend))
            break;

        FrontendWaitForBackendXenbusStateChange(Frontend,
                                                &State);

        status = STATUS_SUCCESS;
        switch (State) {
        case XenbusStateUnknown:
            FrontendSetOffline(Frontend);
            break;

        case XenbusStateClosed:
            if (FrontendIsBackendOnline(Frontend))
                FrontendSetXenbusState(Frontend,
                                       XenbusStateInitialising);
            else
                FrontendSetOffline(Frontend);

            break;

        case XenbusStateConnected:
            FrontendSetXenbusState(Frontend,
                                   XenbusStateClosing);
            break;

        case XenbusStateClosing:
            FrontendSetXenbusState(Frontend,
                                   XenbusStateClosed);
            break;

        case XenbusStateInitialising:
        case XenbusStateInitWait:
            break;

        default:
            ASSERT(FALSE);
            break;
        }
    }

    status = STATUS_UNSUCCESSFUL;
    if (State != XenbusStateInitWait)
        goto fail3;

    status = XENBUS_STORE(WatchAdd,
                          &Frontend->StoreInterface,
                          __FrontendGetBackendPath(Frontend),
                          "state",
                          ThreadGetEvent(Frontend->EjectThread),
                          &Frontend->Watch);
    if (!NT_SUCCESS(status))
        goto fail4;

    Trace("<====\n");
    return STATUS_SUCCESS;

fail4:
    Error("fail4\n");

fail3:
    Error("fail3\n");

    FrontendReleaseBackend(Frontend);

fail2:
    Error("fail2\n");

    FrontendSetOffline(Frontend);

    XENBUS_STORE(Release, &Frontend->StoreInterface);

fail1:
    Error("fail1 (%08x)\n", status);

    Trace("<====\n");
    return status;
}

static FORCEINLINE VOID
__FrontendQueryStatistic(
    _In_ PXENVIF_FRONTEND       Frontend,
    _In_ XENVIF_VIF_STATISTIC   Name,
    _Out_ PULONGLONG            Value
    )
{
    ULONG                       Index;

    ASSERT3U((ULONG)Name, <, XENVIF_VIF_STATISTIC_COUNT);

    *Value = 0;

    if ((ULONG)Name >= XENVIF_VIF_STATISTIC_COUNT)
        return;

    for (Index = 0; Index < Frontend->StatisticsCount; Index++) {
        PXENVIF_FRONTEND_STATISTICS Statistics;

        Statistics = &Frontend->Statistics[Index];
        *Value += Statistics->Value[(ULONG)Name];
    }
}

VOID
FrontendQueryStatistic(
    _In_ PXENVIF_FRONTEND       Frontend,
    _In_ XENVIF_VIF_STATISTIC   Name,
    _Out_ PULONGLONG            Value
    )
{
    __FrontendQueryStatistic(Frontend, Name, Value);
}

VOID
FrontendIncrementStatistic(
    _In_ PXENVIF_FRONTEND       Frontend,
    _In_ XENVIF_VIF_STATISTIC   Name,
    _In_ ULONGLONG              Delta
    )
{
    ULONG                       Index;
    PXENVIF_FRONTEND_STATISTICS Statistics;
    KIRQL                       Irql;

    ASSERT3U((ULONG)Name, <, XENVIF_VIF_STATISTIC_COUNT);

    KeRaiseIrql(DISPATCH_LEVEL, &Irql);

    Index = KeGetCurrentProcessorNumberEx(NULL);

    ASSERT3U(Index, <, Frontend->StatisticsCount);
    Statistics = &Frontend->Statistics[Index];

    Statistics->Value[(ULONG)Name] += Delta;

    KeLowerIrql(Irql);
}

static FORCEINLINE const CHAR *
__FrontendStatisticName(
    _In_ XENVIF_VIF_STATISTIC   Name
    )
{
#define _FRONTEND_STATISTIC_NAME(_Name)     \
    case XENVIF_ ## _Name:                  \
        return #_Name;

    switch (Name) {
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_PACKETS_DROPPED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_BACKEND_ERRORS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_FRONTEND_ERRORS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_UNICAST_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_UNICAST_OCTETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_MULTICAST_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_MULTICAST_OCTETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_BROADCAST_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_BROADCAST_OCTETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_PACKETS_DROPPED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_BACKEND_ERRORS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_FRONTEND_ERRORS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_UNICAST_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_UNICAST_OCTETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_MULTICAST_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_MULTICAST_OCTETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_BROADCAST_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_BROADCAST_OCTETS);

    _FRONTEND_STATISTIC_NAME(TRANSMITTER_TAGGED_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_LLC_SNAP_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_IPV4_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_IPV6_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_TCP_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_UDP_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_GSO_PACKETS);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_IPV4_CHECKSUM_SUCCEEDED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_IPV4_CHECKSUM_FAILED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_IPV4_CHECKSUM_NOT_VALIDATED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_TCP_CHECKSUM_SUCCEEDED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_TCP_CHECKSUM_FAILED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_TCP_CHECKSUM_NOT_VALIDATED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_UDP_CHECKSUM_SUCCEEDED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_UDP_CHECKSUM_FAILED);
    _FRONTEND_STATISTIC_NAME(TRANSMITTER_UDP_CHECKSUM_NOT_VALIDATED);

    _FRONTEND_STATISTIC_NAME(RECEIVER_TAGGED_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_LLC_SNAP_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_IPV4_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_IPV6_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_TCP_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_UDP_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_GSO_PACKETS);
    _FRONTEND_STATISTIC_NAME(RECEIVER_IPV4_CHECKSUM_SUCCEEDED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_IPV4_CHECKSUM_FAILED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_IPV4_CHECKSUM_NOT_VALIDATED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_TCP_CHECKSUM_SUCCEEDED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_TCP_CHECKSUM_FAILED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_TCP_CHECKSUM_NOT_VALIDATED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_UDP_CHECKSUM_SUCCEEDED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_UDP_CHECKSUM_FAILED);
    _FRONTEND_STATISTIC_NAME(RECEIVER_UDP_CHECKSUM_NOT_VALIDATED);

    default:
        break;
    }

    return "UNKNOWN";

#undef  _FRONTEND_STATISTIC_NAME
}

static VOID
FrontendDebugCallback(
    _In_ PVOID              Argument,
    _In_ BOOLEAN            Crashing
    )
{
    PXENVIF_FRONTEND        Frontend = Argument;
    XENVIF_VIF_STATISTIC    Name;

    UNREFERENCED_PARAMETER(Crashing);

    XENBUS_DEBUG(Printf,
                 &Frontend->DebugInterface,
                 "PATH: %s\n",
                 __FrontendGetPath(Frontend));

    XENBUS_DEBUG(Printf,
                 &Frontend->DebugInterface,
                 "STATISTICS:\n");

    for (Name = 0; Name < XENVIF_VIF_STATISTIC_COUNT; Name++) {
        ULONGLONG   Value;

        __FrontendQueryStatistic(Frontend, Name, &Value);

        XENBUS_DEBUG(Printf,
                     &Frontend->DebugInterface,
                     " - %40s %llu\n",
                     __FrontendStatisticName(Name),
                     Value);
    }
}

static NTSTATUS
FrontendSetNumQueues(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    PCHAR                   Buffer;
    ULONG                   BackendMaxQueues;
    NTSTATUS                status;

    status = XENBUS_STORE(Read,
                          &Frontend->StoreInterface,
                          NULL,
                          __FrontendGetBackendPath(Frontend),
                          "multi-queue-max-queues",
                          &Buffer);
    if (NT_SUCCESS(status)) {
        BackendMaxQueues = (ULONG)strtoul(Buffer, NULL, 10);

        XENBUS_STORE(Free,
                     &Frontend->StoreInterface,
                     Buffer);
    } else {
        BackendMaxQueues = 1;
    }

    status = STATUS_INVALID_PARAMETER;
    if (BackendMaxQueues == 0)
        goto fail1;

    Frontend->NumQueues = __min(__FrontendGetMaxQueues(Frontend),
                                BackendMaxQueues);

    Info("%s: %u\n", __FrontendGetPath(Frontend), Frontend->NumQueues);
    return STATUS_SUCCESS;

fail1:
    Error("fail1 %08x\n", status);
    return status;
}

static FORCEINLINE ULONG
__FrontendGetNumQueues(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    ASSERT(Frontend->NumQueues != 0);
    return Frontend->NumQueues;
}

ULONG
FrontendGetNumQueues(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendGetNumQueues(Frontend);
}

static VOID
FrontendSetSplit(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    PCHAR                   Buffer;
    NTSTATUS                status;

    status = XENBUS_STORE(Read,
                          &Frontend->StoreInterface,
                          NULL,
                          __FrontendGetBackendPath(Frontend),
                          "feature-split-event-channels",
                          &Buffer);
    if (NT_SUCCESS(status)) {
        Frontend->Split = (BOOLEAN)strtol(Buffer, NULL, 2);

        XENBUS_STORE(Free,
                     &Frontend->StoreInterface,
                     Buffer);
    } else {
        Frontend->Split = FALSE;
    }

    Info("%s: %s\n", __FrontendGetPath(Frontend),
         (Frontend->Split) ? "TRUE" : "FALSE");
}

static FORCEINLINE BOOLEAN
__FrontendIsSplit(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return Frontend->Split;
}

BOOLEAN
FrontendIsSplit(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return __FrontendIsSplit(Frontend);
}

_IRQL_requires_(DISPATCH_LEVEL)
static FORCEINLINE NTSTATUS
__FrontendUpdateHash(
    _In_ PXENVIF_FRONTEND       Frontend,
    _In_ PXENVIF_FRONTEND_HASH  Hash
    )
{
    PXENVIF_CONTROLLER          Controller;
    ULONG                       Zero = 0;
    ULONG                       NetifAlgorithm;
    ULONG                       Size;
    PULONG                      Mapping;
    ULONG                       Flags;
    NTSTATUS                    status;

    Controller = __FrontendGetController(Frontend);

    switch (Hash->Algorithm) {
    case XENVIF_PACKET_HASH_ALGORITHM_NONE:
    case XENVIF_PACKET_HASH_ALGORITHM_UNSPECIFIED:
        NetifAlgorithm = XEN_NETIF_CTRL_HASH_ALGORITHM_NONE;
        Size = 1;
        Mapping = &Zero;
        Flags = 0;
        break;

    case XENVIF_PACKET_HASH_ALGORITHM_TOEPLITZ:
        NetifAlgorithm = XEN_NETIF_CTRL_HASH_ALGORITHM_TOEPLITZ;
        Size = Hash->Size;
        Mapping = Hash->Mapping;
        Flags = Hash->Flags;
        break;

    default:
        return STATUS_NOT_SUPPORTED;
    }

    status = ControllerSetHashAlgorithm(Controller,
                                        NetifAlgorithm);
    if (!NT_SUCCESS(status))
        goto fail1;

    if (NetifAlgorithm == XEN_NETIF_CTRL_HASH_ALGORITHM_NONE)
        goto done;

    status = ControllerSetHashMappingSize(Controller, Size);
    if (!NT_SUCCESS(status))
        goto fail2;

    status = ControllerSetHashMapping(Controller, Mapping, Size, 0);
    if (!NT_SUCCESS(status))
        goto fail3;

    status = ControllerSetHashKey(Controller, Hash->Key, XENVIF_VIF_HASH_KEY_SIZE);
    if (!NT_SUCCESS(status))
        goto fail4;

    status = ControllerSetHashFlags(Controller, Flags);
    if (!NT_SUCCESS(status))
        goto fail5;

done:
    return STATUS_SUCCESS;

fail5:
    Error("fail5\n");

fail4:
    Error("fail4\n");

fail3:
    Error("fail3\n");

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendSetHashAlgorithm(
    _Out_ PXENVIF_FRONTEND              Frontend,
    _In_ XENVIF_PACKET_HASH_ALGORITHM   Algorithm
    )
{
    XENVIF_FRONTEND_HASH                Hash;
    KIRQL                               Irql;
    NTSTATUS                            status;

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    switch (Algorithm) {
    case XENVIF_PACKET_HASH_ALGORITHM_NONE:
    case XENVIF_PACKET_HASH_ALGORITHM_UNSPECIFIED:
        status = STATUS_SUCCESS;
        break;

    case XENVIF_PACKET_HASH_ALGORITHM_TOEPLITZ:
        // Don't allow toeplitz hashing to be configured for a single
        // queue, or if it has been explicitly disabled
        status = (__FrontendGetNumQueues(Frontend) == 1 ||
                  Frontend->DisableToeplitz != 0) ?
                 STATUS_NOT_SUPPORTED :
                 STATUS_SUCCESS;
        break;

    default:
        status = STATUS_NOT_SUPPORTED;
        break;
    }

    if (!NT_SUCCESS(status))
        goto fail1;

    Info("%s: %s\n", __FrontendGetPath(Frontend),
         (Algorithm == XENVIF_PACKET_HASH_ALGORITHM_NONE) ? "NONE" :
         (Algorithm == XENVIF_PACKET_HASH_ALGORITHM_UNSPECIFIED) ? "UNSPECIFIED" :
         (Algorithm == XENVIF_PACKET_HASH_ALGORITHM_TOEPLITZ) ? "TOEPLITZ" :
         "");

    Hash = Frontend->Hash;

    Hash.Algorithm = Algorithm;

    status = __FrontendUpdateHash(Frontend, &Hash);
    if (!NT_SUCCESS(status))
        goto fail2;

    Frontend->Hash = Hash;

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendQueryHashTypes(
    _Out_ PXENVIF_FRONTEND  Frontend,
    _Out_ PULONG            Types
    )
{
    KIRQL                   Irql;
    ULONG                   Flags;
    NTSTATUS                status;

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    status = ControllerGetHashFlags(__FrontendGetController(Frontend),
                                    &Flags);
    if (!NT_SUCCESS(status))
        goto fail1;

    *Types = 0;
    if (Flags & XEN_NETIF_CTRL_HASH_TYPE_IPV4)
        *Types |= 1 << XENVIF_PACKET_HASH_TYPE_IPV4;
    if (Flags & XEN_NETIF_CTRL_HASH_TYPE_IPV4_TCP)
        *Types |= 1 << XENVIF_PACKET_HASH_TYPE_IPV4_TCP;
    if (Flags & XEN_NETIF_CTRL_HASH_TYPE_IPV6)
        *Types |= 1 << XENVIF_PACKET_HASH_TYPE_IPV6;
    if (Flags & XEN_NETIF_CTRL_HASH_TYPE_IPV6_TCP)
        *Types |= 1 << XENVIF_PACKET_HASH_TYPE_IPV6_TCP;

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendSetHashMapping(
    _Out_ PXENVIF_FRONTEND  Frontend,
    _In_reads_(Size) PULONG Mapping,
    _In_ ULONG              Size
    )
{
    XENVIF_FRONTEND_HASH    Hash;
    KIRQL                   Irql;
    NTSTATUS                status;

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    status = STATUS_INVALID_PARAMETER;
    if (Size > XENVIF_FRONTEND_MAXIMUM_HASH_MAPPING_SIZE)
        goto fail1;

    Hash = Frontend->Hash;

    RtlCopyMemory(Hash.Mapping, Mapping, sizeof (ULONG) * Size);
    Hash.Size = Size;

    status = __FrontendUpdateHash(Frontend, &Hash);
    if (!NT_SUCCESS(status))
        goto fail2;

    Frontend->Hash = Hash;

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return STATUS_SUCCESS;

fail2:
    Error("fail2\n");

fail1:
    Error("fail1 (%08x)\n", status);

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendSetHashKey(
    _Out_ PXENVIF_FRONTEND  Frontend,
    _In_ PUCHAR             Key
    )
{
    XENVIF_FRONTEND_HASH    Hash;
    KIRQL                   Irql;
    NTSTATUS                status;

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    Hash = Frontend->Hash;

    RtlCopyMemory(Hash.Key, Key, XENVIF_VIF_HASH_KEY_SIZE);

    status = __FrontendUpdateHash(Frontend, &Hash);
    if (!NT_SUCCESS(status))
        goto fail1;

    Frontend->Hash = Hash;

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendSetHashTypes(
    _Out_ PXENVIF_FRONTEND  Frontend,
    _In_ ULONG              Types
    )
{
    XENVIF_FRONTEND_HASH    Hash;
    KIRQL                   Irql;
    ULONG                   Flags;
    NTSTATUS                status;

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    Hash = Frontend->Hash;

    Flags = 0;
    if (Types & (1 << XENVIF_PACKET_HASH_TYPE_IPV4))
        Flags |= XEN_NETIF_CTRL_HASH_TYPE_IPV4;
    if (Types & (1 << XENVIF_PACKET_HASH_TYPE_IPV4_TCP))
        Flags |= XEN_NETIF_CTRL_HASH_TYPE_IPV4_TCP;
    if (Types & (1 << XENVIF_PACKET_HASH_TYPE_IPV6))
        Flags |= XEN_NETIF_CTRL_HASH_TYPE_IPV6;
    if (Types & (1 << XENVIF_PACKET_HASH_TYPE_IPV6_TCP))
        Flags |= XEN_NETIF_CTRL_HASH_TYPE_IPV6_TCP;

    Hash.Flags = Flags;

    status = __FrontendUpdateHash(Frontend, &Hash);
    if (!NT_SUCCESS(status))
        goto fail1;

    Frontend->Hash = Hash;

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return STATUS_SUCCESS;

fail1:
    Error("fail1 (%08x)\n", status);

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    return status;
}

ULONG
FrontendGetQueue(
    _In_ PXENVIF_FRONTEND               Frontend,
    _In_ XENVIF_PACKET_HASH_ALGORITHM   Algorithm,
    _In_ ULONG                          Value
    )
{
    ULONG                               Queue;

    switch (Algorithm) {
    case XENVIF_PACKET_HASH_ALGORITHM_NONE:
    case XENVIF_PACKET_HASH_ALGORITHM_UNSPECIFIED:
        Queue = Value % __FrontendGetNumQueues(Frontend);
        break;

    case XENVIF_PACKET_HASH_ALGORITHM_TOEPLITZ:
        Queue = (Frontend->Hash.Size != 0) ?
                Frontend->Hash.Mapping[Value % Frontend->Hash.Size] :
                0;
        break;

    default:
        ASSERT(FALSE);
        Queue = 0;
        break;
    }

    return Queue;
}

_IRQL_requires_(DISPATCH_LEVEL)
static NTSTATUS
FrontendConnect(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    XenbusState             State;
    ULONG                   Attempt;
    NTSTATUS                status;

    Trace("====>\n");

    status = XENBUS_DEBUG(Acquire, &Frontend->DebugInterface);
    if (!NT_SUCCESS(status))
        goto fail1;

    status = XENBUS_DEBUG(Register,
                          &Frontend->DebugInterface,
                          __MODULE__ "|FRONTEND",
                          FrontendDebugCallback,
                          Frontend,
                          &Frontend->DebugCallback);
    if (!NT_SUCCESS(status))
        goto fail2;

    status = MacConnect(__FrontendGetMac(Frontend));
    if (!NT_SUCCESS(status))
        goto fail3;

    status = FrontendSetNumQueues(Frontend);
    if (!NT_SUCCESS(status))
        goto fail4;

    FrontendSetSplit(Frontend);

    status = ReceiverConnect(__FrontendGetReceiver(Frontend));
    if (!NT_SUCCESS(status))
        goto fail5;

    status = TransmitterConnect(__FrontendGetTransmitter(Frontend));
    if (!NT_SUCCESS(status))
        goto fail6;

    status = ControllerConnect(__FrontendGetController(Frontend));
    if (!NT_SUCCESS(status))
        goto fail7;

    Attempt = 0;
    do {
        PXENBUS_STORE_TRANSACTION   Transaction;

        status = XENBUS_STORE(TransactionStart,
                              &Frontend->StoreInterface,
                              &Transaction);
        if (!NT_SUCCESS(status))
            break;

        status = ReceiverStoreWrite(__FrontendGetReceiver(Frontend),
                                    Transaction);
        if (!NT_SUCCESS(status))
            goto abort;

        status = TransmitterStoreWrite(__FrontendGetTransmitter(Frontend),
                                       Transaction);
        if (!NT_SUCCESS(status))
            goto abort;

        status = ControllerStoreWrite(__FrontendGetController(Frontend),
                                      Transaction);
        if (!NT_SUCCESS(status))
            goto abort;

        status = XENBUS_STORE(Printf,
                              &Frontend->StoreInterface,
                              Transaction,
                              __FrontendGetPath(Frontend),
                              "multi-queue-num-queues",
                              "%u",
                              __FrontendGetNumQueues(Frontend));
        if (!NT_SUCCESS(status))
            goto abort;

        status = XENBUS_STORE(TransactionEnd,
                              &Frontend->StoreInterface,
                              Transaction,
                              TRUE);
        if (status != STATUS_RETRY || ++Attempt > 10)
            break;

        continue;

abort:
        (VOID) XENBUS_STORE(TransactionEnd,
                            &Frontend->StoreInterface,
                            Transaction,
                            FALSE);
        break;
    } while (status == STATUS_RETRY);

    if (!NT_SUCCESS(status))
        goto fail8;

    State = XenbusStateUnknown;
    while (State != XenbusStateConnected) {
        if (!FrontendIsOnline(Frontend))
            break;

        FrontendWaitForBackendXenbusStateChange(Frontend,
                                                &State);

        status = STATUS_SUCCESS;
        switch (State) {
        case XenbusStateUnknown:
            FrontendSetOffline(Frontend);
            break;

        case XenbusStateInitWait:
        case XenbusStateInitialised:
            FrontendSetXenbusState(Frontend,
                                   XenbusStateConnected);
            break;

        case XenbusStateClosing:
            FrontendSetXenbusState(Frontend,
                                   XenbusStateClosed);
            break;

        case XenbusStateConnected:
        case XenbusStateClosed:
            break;

        default:
            ASSERT(FALSE);
            break;
        }
    }

    status = STATUS_UNSUCCESSFUL;
    if (State != XenbusStateConnected)
        goto fail9;

    ControllerEnable(__FrontendGetController(Frontend));

    ThreadWake(Frontend->MibThread);

    Trace("<====\n");
    return STATUS_SUCCESS;

fail9:
    Error("fail9\n");

fail8:
    Error("fail8\n");

    ControllerDisconnect(__FrontendGetController(Frontend));

fail7:
    Error("fail7\n");

    TransmitterDisconnect(__FrontendGetTransmitter(Frontend));

fail6:
    Error("fail6\n");

    ReceiverDisconnect(__FrontendGetReceiver(Frontend));

fail5:
    Error("fail5\n");

fail4:
    Error("fail4\n");

    MacDisconnect(__FrontendGetMac(Frontend));

    Frontend->Split = FALSE;
    Frontend->NumQueues = 0;

fail3:
    Error("fail3\n");

    XENBUS_DEBUG(Deregister,
                 &Frontend->DebugInterface,
                 Frontend->DebugCallback);
    Frontend->DebugCallback = NULL;

fail2:
    Error("fail2\n");

    XENBUS_DEBUG(Release, &Frontend->DebugInterface);

fail1:
    Error("fail1 (%08x)\n", status);

    Trace("<====\n");
    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendDisconnect(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    Trace("====>\n");

    ControllerDisable(__FrontendGetController(Frontend));

    ControllerDisconnect(__FrontendGetController(Frontend));
    TransmitterDisconnect(__FrontendGetTransmitter(Frontend));
    ReceiverDisconnect(__FrontendGetReceiver(Frontend));
    MacDisconnect(__FrontendGetMac(Frontend));

    Frontend->Split = FALSE;
    Frontend->NumQueues = 0;

    XENBUS_DEBUG(Deregister,
                 &Frontend->DebugInterface,
                 Frontend->DebugCallback);
    Frontend->DebugCallback = NULL;

    XENBUS_DEBUG(Release, &Frontend->DebugInterface);

    Trace("<====\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
static NTSTATUS
FrontendEnable(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    NTSTATUS                status;

    Trace("====>\n");

    status = MacEnable(__FrontendGetMac(Frontend));
    if (!NT_SUCCESS(status))
        goto fail1;

    status = ReceiverEnable(__FrontendGetReceiver(Frontend));
    if (!NT_SUCCESS(status))
        goto fail2;

    status = TransmitterEnable(__FrontendGetTransmitter(Frontend));
    if (!NT_SUCCESS(status))
        goto fail3;

    status = __FrontendUpdateHash(Frontend, &Frontend->Hash);
    if (!NT_SUCCESS(status))
        goto fail4;

    (VOID) FrontendNotifyMulticastAddresses(Frontend, TRUE);

    Trace("<====\n");
    return STATUS_SUCCESS;

fail4:
    Error("fail4\n");

    TransmitterDisable(__FrontendGetTransmitter(Frontend));

fail3:
    Error("fail3\n");

    ReceiverDisable(__FrontendGetReceiver(Frontend));

fail2:
    Error("fail2\n");

    MacDisable(__FrontendGetMac(Frontend));

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
FrontendDisable(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    Trace("====>\n");

    (VOID) FrontendNotifyMulticastAddresses(Frontend, FALSE);

    TransmitterDisable(__FrontendGetTransmitter(Frontend));
    ReceiverDisable(__FrontendGetReceiver(Frontend));
    MacDisable(__FrontendGetMac(Frontend));

    Trace("<====\n");
}

_IRQL_requires_(DISPATCH_LEVEL)
static FORCEINLINE BOOLEAN
FrontendIsPoisoned(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    return TransmitterIsPoisoned(__FrontendGetTransmitter(Frontend));
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendSetState(
    _Out_ PXENVIF_FRONTEND      Frontend,
    _In_ XENVIF_FRONTEND_STATE  State
    )
{
    BOOLEAN                     Failed;
    KIRQL                       Irql;

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    Info("%s: ====> '%s' -> '%s'\n",
         __FrontendGetPath(Frontend),
         FrontendStateName(Frontend->State),
         FrontendStateName(State));

    Failed = FALSE;
    while (Frontend->State != State && !Failed) {
        NTSTATUS    status;

        switch (Frontend->State) {
        case FRONTEND_UNKNOWN:
            switch (State) {
            case FRONTEND_CLOSED:
            case FRONTEND_PREPARED:
            case FRONTEND_CONNECTED:
            case FRONTEND_ENABLED:
                status = FrontendPrepare(Frontend);
                if (NT_SUCCESS(status)) {
                    Frontend->State = FRONTEND_PREPARED;
                } else {
                    Failed = TRUE;
                }
                break;

            default:
                ASSERT(FALSE);
                break;
            }
            break;

        case FRONTEND_CLOSED:
            switch (State) {
            case FRONTEND_PREPARED:
            case FRONTEND_CONNECTED:
            case FRONTEND_ENABLED:
                status = FrontendPrepare(Frontend);
                if (NT_SUCCESS(status)) {
                    Frontend->State = FRONTEND_PREPARED;
                } else {
                    Failed = TRUE;
                }
                break;

            case FRONTEND_UNKNOWN:
                Frontend->State = FRONTEND_UNKNOWN;
                break;

            default:
                ASSERT(FALSE);
                break;
            }
            break;

        case FRONTEND_PREPARED:
            switch (State) {
            case FRONTEND_CONNECTED:
            case FRONTEND_ENABLED:
                status = FrontendConnect(Frontend);
                if (NT_SUCCESS(status)) {
                    Frontend->State = FRONTEND_CONNECTED;
                } else {
                    FrontendClose(Frontend);
                    Frontend->State = FRONTEND_CLOSED;

                    Failed = TRUE;
                }
                break;

            case FRONTEND_CLOSED:
            case FRONTEND_UNKNOWN:
                FrontendClose(Frontend);
                Frontend->State = FRONTEND_CLOSED;
                break;

            default:
                ASSERT(FALSE);
                break;
            }
            break;

        case FRONTEND_CONNECTED:
            switch (State) {
            case FRONTEND_ENABLED:
                status = FrontendEnable(Frontend);
                if (NT_SUCCESS(status)) {
                    Frontend->State = FRONTEND_ENABLED;
                } else {
                    FrontendClose(Frontend);
                    Frontend->State = FRONTEND_CLOSED;

                    FrontendDisconnect(Frontend);
                    Failed = TRUE;
                }
                break;

            case FRONTEND_PREPARED:
            case FRONTEND_CLOSED:
            case FRONTEND_UNKNOWN:
                FrontendClose(Frontend);
                Frontend->State = FRONTEND_CLOSED;

                FrontendDisconnect(Frontend);
                break;

            default:
                ASSERT(FALSE);
                break;
            }
            break;

        case FRONTEND_POISONED:
            switch (State) {
            case FRONTEND_CONNECTED:
            case FRONTEND_PREPARED:
            case FRONTEND_CLOSED:
            case FRONTEND_UNKNOWN:
                FrontendClose(Frontend);
                Frontend->State = FRONTEND_CLOSED;

                FrontendDisconnect(Frontend);
                break;

            default:
                ASSERT(FALSE);
                break;
            }
            break;

        case FRONTEND_ENABLED:
            switch (State) {
            case FRONTEND_CONNECTED:
            case FRONTEND_PREPARED:
            case FRONTEND_CLOSED:
            case FRONTEND_UNKNOWN:
                FrontendDisable(Frontend);
                if (FrontendIsPoisoned(Frontend)) {
                    Frontend->State = FRONTEND_POISONED;
                } else {
                    Frontend->State = FRONTEND_CONNECTED;
                }
                break;

            default:
                ASSERT(FALSE);
                break;
            }
            break;

        default:
            ASSERT(FALSE);
            break;
        }

        Info("%s in state '%s'\n",
             __FrontendGetPath(Frontend),
             FrontendStateName(Frontend->State));
    }

    KeReleaseSpinLock(&Frontend->Lock, Irql);

    Info("%s: <=====\n", __FrontendGetPath(Frontend));

    return (!Failed) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

_IRQL_requires_(DISPATCH_LEVEL)
static FORCEINLINE VOID
__FrontendResume(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    ASSERT3U(KeGetCurrentIrql(), ==, DISPATCH_LEVEL);

    ASSERT3U(Frontend->State, ==, FRONTEND_UNKNOWN);
    (VOID) FrontendSetState(Frontend, FRONTEND_CLOSED);
}

_IRQL_requires_(DISPATCH_LEVEL)
static FORCEINLINE VOID
__FrontendSuspend(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    ASSERT3U(KeGetCurrentIrql(), ==, DISPATCH_LEVEL);

    (VOID) FrontendSetState(Frontend, FRONTEND_UNKNOWN);
}

_IRQL_requires_(HIGH_LEVEL)
static DECLSPEC_NOINLINE VOID
FrontendSuspendCallbackEarly(
    _In_ PVOID          Argument
    )
{
    PXENVIF_FRONTEND    Frontend = Argument;

    Frontend->Online = FALSE;
}

_IRQL_requires_(DISPATCH_LEVEL)
static DECLSPEC_NOINLINE VOID
FrontendSuspendCallbackLate(
    _In_ PVOID          Argument
    )
{
    PXENVIF_FRONTEND    Frontend = Argument;

    __FrontendSuspend(Frontend);
    __FrontendResume(Frontend);
}

_IRQL_requires_min_(PASSIVE_LEVEL)
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
FrontendResume(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    KIRQL                   Irql;
    NTSTATUS                status;

    Trace("====>\n");

    KeRaiseIrql(DISPATCH_LEVEL, &Irql);

    status = XENBUS_SUSPEND(Acquire, &Frontend->SuspendInterface);
    if (!NT_SUCCESS(status))
        goto fail1;

    __FrontendResume(Frontend);

    status = XENBUS_SUSPEND(Register,
                            &Frontend->SuspendInterface,
                            SUSPEND_CALLBACK_EARLY,
                            FrontendSuspendCallbackEarly,
                            Frontend,
                            &Frontend->SuspendCallbackEarly);
    if (!NT_SUCCESS(status))
        goto fail2;

    status = XENBUS_SUSPEND(Register,
                            &Frontend->SuspendInterface,
                            SUSPEND_CALLBACK_LATE,
                            FrontendSuspendCallbackLate,
                            Frontend,
                            &Frontend->SuspendCallbackLate);
    if (!NT_SUCCESS(status))
        goto fail3;

    KeLowerIrql(Irql);

    KeClearEvent(&Frontend->EjectEvent);
    ThreadWake(Frontend->EjectThread);

    Trace("waiting for eject thread\n");

    (VOID) KeWaitForSingleObject(&Frontend->EjectEvent,
                                 Executive,
                                 KernelMode,
                                 FALSE,
                                 NULL);

    Trace("<====\n");

    return STATUS_SUCCESS;
    
fail3:
    Error("fail3\n");

    XENBUS_SUSPEND(Deregister,
                   &Frontend->SuspendInterface,
                   Frontend->SuspendCallbackEarly);
    Frontend->SuspendCallbackEarly = NULL;

fail2:
    Error("fail2\n");

    __FrontendSuspend(Frontend);

    XENBUS_SUSPEND(Release, &Frontend->SuspendInterface);

fail1:
    Error("fail1 (%08x)\n", status);

    KeLowerIrql(Irql);

    return status;
}

_IRQL_requires_min_(PASSIVE_LEVEL)
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
FrontendSuspend(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    KIRQL                   Irql;

    Trace("====>\n");

    KeRaiseIrql(DISPATCH_LEVEL, &Irql);

    XENBUS_SUSPEND(Deregister,
                   &Frontend->SuspendInterface,
                   Frontend->SuspendCallbackLate);
    Frontend->SuspendCallbackLate = NULL;

    XENBUS_SUSPEND(Deregister,
                   &Frontend->SuspendInterface,
                   Frontend->SuspendCallbackEarly);
    Frontend->SuspendCallbackEarly = NULL;

    __FrontendSuspend(Frontend);

    XENBUS_SUSPEND(Release, &Frontend->SuspendInterface);

    KeLowerIrql(Irql);

    KeClearEvent(&Frontend->EjectEvent);
    ThreadWake(Frontend->EjectThread);

    Trace("waiting for eject thread\n");

    (VOID) KeWaitForSingleObject(&Frontend->EjectEvent,
                                 Executive,
                                 KernelMode,
                                 FALSE,
                                 NULL);

    Trace("<====\n");
}

// Returns TRUE if grants are still deferred.
_IRQL_requires_(DISPATCH_LEVEL)
static BOOLEAN
__FrontendReclaim(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    BOOLEAN                 Deferring;

    Deferring = FALSE;

    if (ControllerReclaim(__FrontendGetController(Frontend)))
        Deferring = TRUE;

    if (ReceiverReclaim(__FrontendGetReceiver(Frontend)))
        Deferring = TRUE;

    if (TransmitterReclaim(__FrontendGetTransmitter(Frontend)))
        Deferring = TRUE;

    return Deferring;
}

#define XENVIF_FRONTEND_RECLAIM_PERIOD  TIME_MS(1000)

_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
FrontendReclaim(
    _In_ PXENVIF_THREAD     Self,
    _In_ PVOID              Context
    )
{
    PXENVIF_FRONTEND        Frontend = Context;
    LARGE_INTEGER           Timeout;

    Trace("%s: ====>\n", __FrontendGetPath(Frontend));

    Timeout.QuadPart = TIME_RELATIVE(XENVIF_FRONTEND_RECLAIM_PERIOD);

    for (;;) {
        PKEVENT Event;
        BOOLEAN Deferring;
        KIRQL   Irql;

        Event = ThreadGetEvent(Self);

        (VOID) KeWaitForSingleObject(Event,
                                     Executive,
                                     KernelMode,
                                     FALSE,
                                     &Timeout);
        KeClearEvent(Event);

        if (ThreadIsAlerted(Self))
            break;

        KeRaiseIrql(DISPATCH_LEVEL, &Irql);
        Deferring = __FrontendReclaim(Frontend);
        KeLowerIrql(Irql);

        if (Deferring)
            Trace("%s: grants outstanding\n", __FrontendGetPath(Frontend));
    }

    Trace("%s: <====\n", __FrontendGetPath(Frontend));

    return STATUS_SUCCESS;
}

#define XENVIF_FRONTEND_D0TOD3_RECLAIM_PERIOD   TIME_MS(100)

_IRQL_requires_(PASSIVE_LEVEL)
VOID
FrontendD0ToD3(
    _In_ PXENVIF_FRONTEND   Frontend
    )
{
    LARGE_INTEGER           Timeout;
    ULONG                   Count;
    KIRQL                   Irql;

    ASSERT3U(KeGetCurrentIrql(), ==, PASSIVE_LEVEL);

    Timeout.QuadPart = TIME_RELATIVE(XENVIF_FRONTEND_D0TOD3_RECLAIM_PERIOD);

    for (Count = 0; ; Count++) {
        BOOLEAN Deferring;

        KeRaiseIrql(DISPATCH_LEVEL, &Irql);
        Deferring = __FrontendReclaim(Frontend);
        KeLowerIrql(Irql);

        if (!Deferring)
            break;

        if (Count % 100 == 0)
            Warning("%s: waiting for the backend to release grants\n",
                    __FrontendGetPath(Frontend));

        (VOID) KeDelayExecutionThread(KernelMode, FALSE, &Timeout);
    }

    KeAcquireSpinLock(&Frontend->Lock, &Irql);

    ASSERT(Frontend->State == FRONTEND_CLOSED ||
           Frontend->State == FRONTEND_UNKNOWN);

    ControllerD0ToD3(__FrontendGetController(Frontend));
    TransmitterD0ToD3(__FrontendGetTransmitter(Frontend));
    ReceiverD0ToD3(__FrontendGetReceiver(Frontend));

    KeReleaseSpinLock(&Frontend->Lock, Irql);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
FrontendInitialize(
    _In_ PXENVIF_PDO            Pdo,
    _Outptr_ PXENVIF_FRONTEND   *Frontend
    )
{
    PCHAR                       Name;
    ULONG                       Length;
    PCHAR                       Path;
    PCHAR                       Prefix;
    HANDLE                      ParametersKey;
    ULONG                       FrontendDisableToeplitz;
    NTSTATUS                    status;

    Trace("====>\n");

    ASSERT3U(KeGetCurrentIrql(), ==, PASSIVE_LEVEL);

    Name = PdoGetName(Pdo);

    Length = sizeof ("devices/vif/") + (ULONG)strlen(Name);
    Path = __FrontendAllocate(Length);

    status = STATUS_NO_MEMORY;
    if (Path == NULL)
        goto fail1;

    status = RtlStringCbPrintfA(Path, 
                                Length,
                                "device/vif/%s", 
                                Name);
    if (!NT_SUCCESS(status))
        goto fail2;

    Length = sizeof ("attr/vif/") + (ULONG)strlen(Name);
    Prefix = __FrontendAllocate(Length);

    status = STATUS_NO_MEMORY;
    if (Prefix == NULL)
        goto fail3;

    status = RtlStringCbPrintfA(Prefix, 
                                Length,
                                "attr/vif/%s",
                                Name);
    if (!NT_SUCCESS(status))
        goto fail4;

    *Frontend = __FrontendAllocate(sizeof (XENVIF_FRONTEND));

    status = STATUS_NO_MEMORY;
    if (*Frontend == NULL)
        goto fail5;

    (*Frontend)->Pdo = Pdo;
    (*Frontend)->Path = Path;
    (*Frontend)->Prefix = Prefix;
    (*Frontend)->BackendDomain = DOMID_INVALID;

    KeInitializeSpinLock(&(*Frontend)->Lock);

    (*Frontend)->Online = TRUE;

    FdoGetDebugInterface(PdoGetFdo(Pdo), &(*Frontend)->DebugInterface);
    FdoGetSuspendInterface(PdoGetFdo(Pdo), &(*Frontend)->SuspendInterface);
    FdoGetStoreInterface(PdoGetFdo(Pdo), &(*Frontend)->StoreInterface);

    FrontendSetMaxQueues(*Frontend);
    (*Frontend)->Hash.Algorithm = XENVIF_PACKET_HASH_ALGORITHM_UNSPECIFIED;

    (*Frontend)->DisableToeplitz = 0;

    ParametersKey = DriverGetParametersKey();

    status = RegistryQueryDwordValue(ParametersKey,
                                     "FrontendDisableToeplitz",
                                     &FrontendDisableToeplitz);
    if (NT_SUCCESS(status))
        (*Frontend)->DisableToeplitz = FrontendDisableToeplitz;

    status = MacInitialize(*Frontend, &(*Frontend)->Mac);
    if (!NT_SUCCESS(status))
        goto fail6;

    status = ReceiverInitialize(*Frontend, &(*Frontend)->Receiver);
    if (!NT_SUCCESS(status))
        goto fail7;

    status = TransmitterInitialize(*Frontend, &(*Frontend)->Transmitter);
    if (!NT_SUCCESS(status))
        goto fail8;

    status = ControllerInitialize(*Frontend, &(*Frontend)->Controller);
    if (!NT_SUCCESS(status))
        goto fail9;

    KeInitializeEvent(&(*Frontend)->EjectEvent, NotificationEvent, FALSE);

    status = ThreadCreate(FrontendEject, *Frontend, &(*Frontend)->EjectThread);
    if (!NT_SUCCESS(status))
        goto fail10;

    status = ThreadCreate(FrontendMib, *Frontend, &(*Frontend)->MibThread);
    if (!NT_SUCCESS(status))
        goto fail11;

    (*Frontend)->StatisticsCount = KeQueryMaximumProcessorCountEx(ALL_PROCESSOR_GROUPS);
    (*Frontend)->Statistics = __FrontendAllocate(sizeof (XENVIF_FRONTEND_STATISTICS) *
                                                 (*Frontend)->StatisticsCount);

    status = STATUS_NO_MEMORY;
    if ((*Frontend)->Statistics == NULL)
        goto fail12;

    status = ThreadCreate(FrontendReclaim,
                          *Frontend,
                          &(*Frontend)->ReclaimThread);
    if (!NT_SUCCESS(status))
        goto fail13;

    Trace("<====\n");

    return STATUS_SUCCESS;

fail13:
    Error("fail13\n");

    __FrontendFree((*Frontend)->Statistics);
    (*Frontend)->Statistics = NULL;

fail12:
    Error("fail12\n");

    ThreadAlert((*Frontend)->MibThread);
    ThreadJoin((*Frontend)->MibThread);
    (*Frontend)->MibThread = NULL;

fail11:
    Error("fail11\n");

    ThreadAlert((*Frontend)->EjectThread);
    ThreadJoin((*Frontend)->EjectThread);
    (*Frontend)->EjectThread = NULL;

fail10:
    Error("fail10\n");

    RtlZeroMemory(&(*Frontend)->EjectEvent, sizeof (KEVENT));

    ControllerTeardown(__FrontendGetController(*Frontend));
    (*Frontend)->Controller = NULL;

fail9:
    TransmitterTeardown(__FrontendGetTransmitter(*Frontend));
    (*Frontend)->Transmitter = NULL;

fail8:
    Error("fail8\n");

    ReceiverTeardown(__FrontendGetReceiver(*Frontend));
    (*Frontend)->Receiver = NULL;

fail7:
    Error("fail7\n");

    MacTeardown(__FrontendGetMac(*Frontend));
    (*Frontend)->Mac = NULL;

fail6:
    Error("fail6\n");

    (*Frontend)->DisableToeplitz = 0;

    RtlZeroMemory(&(*Frontend)->Hash, sizeof (XENVIF_FRONTEND_HASH));
    (*Frontend)->MaxQueues = 0;

    RtlZeroMemory(&(*Frontend)->StoreInterface,
                  sizeof (XENBUS_STORE_INTERFACE));

    RtlZeroMemory(&(*Frontend)->SuspendInterface,
                  sizeof (XENBUS_SUSPEND_INTERFACE));

    RtlZeroMemory(&(*Frontend)->DebugInterface,
                  sizeof (XENBUS_DEBUG_INTERFACE));

    (*Frontend)->Online = FALSE;

    RtlZeroMemory(&(*Frontend)->Lock, sizeof (KSPIN_LOCK));

    (*Frontend)->BackendDomain = 0;
    (*Frontend)->Prefix = NULL;
    (*Frontend)->Path = NULL;
    (*Frontend)->Pdo = NULL;

    ASSERT(IsZeroMemory(*Frontend, sizeof (XENVIF_FRONTEND)));

    __FrontendFree(*Frontend);
    *Frontend = NULL;

fail5:
    Error("fail5\n");

fail4:
    Error("fail4\n");

    __FrontendFree(Prefix);

fail3:
    Error("fail3\n");

fail2:
    Error("fail2\n");

    __FrontendFree(Path);

fail1:
    Error("fail1 (%08x)\n", status);

    return status;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
FrontendTeardown(
    _Out_ PXENVIF_FRONTEND  Frontend
    )
{
    Trace("====>\n");

    ASSERT3U(KeGetCurrentIrql(), ==, PASSIVE_LEVEL);

    ASSERT(Frontend->State == FRONTEND_UNKNOWN);

    ThreadAlert(Frontend->ReclaimThread);
    ThreadJoin(Frontend->ReclaimThread);
    Frontend->ReclaimThread = NULL;

    __FrontendFree(Frontend->Statistics);
    Frontend->Statistics = NULL;
    Frontend->StatisticsCount = 0;

    ThreadAlert(Frontend->MibThread);
    ThreadJoin(Frontend->MibThread);
    Frontend->MibThread = NULL;

    if (Frontend->AddressCount != 0) {
        __FrontendFree(Frontend->AddressTable);

        Frontend->AddressTable = NULL;
        Frontend->AddressCount = 0;
    }

    RtlZeroMemory(Frontend->Alias, sizeof (Frontend->Alias));
    Frontend->InterfaceIndex = 0;

    ThreadAlert(Frontend->EjectThread);
    ThreadJoin(Frontend->EjectThread);
    Frontend->EjectThread = NULL;

    RtlZeroMemory(&Frontend->EjectEvent, sizeof (KEVENT));

    ControllerTeardown(__FrontendGetController(Frontend));
    Frontend->Controller = NULL;

    TransmitterTeardown(__FrontendGetTransmitter(Frontend));
    Frontend->Transmitter = NULL;

    ReceiverTeardown(__FrontendGetReceiver(Frontend));
    Frontend->Receiver = NULL;

    MacTeardown(__FrontendGetMac(Frontend));
    Frontend->Mac = NULL;

    Frontend->DisableToeplitz = 0;

    RtlZeroMemory(&Frontend->Hash, sizeof (XENVIF_FRONTEND_HASH));
    Frontend->MaxQueues = 0;

    RtlZeroMemory(&Frontend->StoreInterface,
                  sizeof (XENBUS_STORE_INTERFACE));

    RtlZeroMemory(&Frontend->SuspendInterface,
                  sizeof (XENBUS_SUSPEND_INTERFACE));

    RtlZeroMemory(&Frontend->DebugInterface,
                  sizeof (XENBUS_DEBUG_INTERFACE));

    Frontend->Online = FALSE;

    RtlZeroMemory(&Frontend->Lock, sizeof (KSPIN_LOCK));

    Frontend->BackendDomain = 0;

    __FrontendFree(Frontend->Prefix);
    Frontend->Prefix = NULL;

    __FrontendFree(Frontend->Path);
    Frontend->Path = NULL;

    Frontend->Pdo = NULL;

    ASSERT(IsZeroMemory(Frontend, sizeof (XENVIF_FRONTEND)));

    __FrontendFree(Frontend);

    Trace("<====\n");
}

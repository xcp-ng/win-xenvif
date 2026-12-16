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

#ifndef _XENVIF_PARSE_H
#define _XENVIF_PARSE_H

#include <wdm.h>
#include <vif_interface.h>

// Bytes of a packet that are not yet pulled up into a header buffer.
typedef struct _XENVIF_PACKET_PAYLOAD {
    // First MDL. The bytes continue through Mdl->Next.
    PMDL    Mdl;
    // Offset of the first byte in the data of Mdl.
    ULONG   Offset;
    // Number of bytes.
    ULONG   Length;
} XENVIF_PACKET_PAYLOAD, *PXENVIF_PACKET_PAYLOAD;

// Move the first Length bytes of Payload into Buffer.
// Return FALSE and change nothing if Payload holds fewer than Length bytes.
_Success_(return != FALSE)
typedef BOOLEAN
XENVIF_PARSE_PULLUP(
    // Context passed to ParsePacket().
    _In_ PVOID                                             Argument,
    _Out_writes_bytes_(Length) PUCHAR                      Buffer,
    // On returning TRUE, Payload is advanced past the moved bytes. MDLs that
    // are completely moved may be freed.
    _Inout_ _Always_(_Post_valid_) PXENVIF_PACKET_PAYLOAD  Payload,
    _In_ ULONG                                             Length
    );

typedef XENVIF_PARSE_PULLUP*    PXENVIF_PARSE_PULLUP;

// Pull up the headers of a packet into StartVa, in packet order: Ethernet (with
// optional 802.1Q tag), then LLC/SNAP or IPv4/IPv6 (with options), then TCP or
// UDP unless the packet is an IP fragment.
// Stop with STATUS_SUCCESS at an unrecognized protocol.
//
// Return STATUS_UNSUCCESSFUL if a header is truncated, invalid or longer than
// StartLen allows. Bytes of the failed header may already be moved out of
// Payload. Callers should keep track of the initial payload length to know
// exactly how many bytes were pulled up.
extern NTSTATUS
ParsePacket(
    // Receives the headers at their offsets in the packet.
    _Out_writes_bytes_to_(StartLen, Info->Length) PUCHAR   StartVa,
    _In_ ULONG                                             StartLen,
    _In_ PXENVIF_PARSE_PULLUP                              Pullup,
    // Passed to Pullup.
    _In_ PVOID                                             Argument,
    // On entry, the whole packet. On return, the bytes after the headers that
    // Info->Length counts, minus any bytes of a failed header.
    _Inout_ _Always_(_Post_valid_) PXENVIF_PACKET_PAYLOAD  Payload,
    // Must be zero-initialized on entry. On return, describes the headers that
    // parsed successfully. The fields of a failed header are zero.
    _Inout_ _Always_(_Post_valid_) PXENVIF_PACKET_INFO     Info
    );

#endif  // _XENVIF_PARSE_H

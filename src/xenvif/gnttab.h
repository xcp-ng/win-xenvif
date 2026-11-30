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

#endif  // _XENVIF_GNTTAB_H

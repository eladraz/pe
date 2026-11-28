/*
 * Copyright (c) 2008-2026, Integrity Project Ltd. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * Neither the name of the Integrity Project nor the names of its contributors
 * may be used to endorse or promote products derived from this software
 * without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE
 */

/*
 * rvaReader.h
 *
 * Private helpers shared by the directory parsers: read bytes at an RVA of
 * the image. Only the raw data of a section is addressable, and a read must be
 * completely inside one section. Every failure throws cException.
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#ifndef __TBA_PE_RVA_READER_H
#define __TBA_PE_RVA_READER_H

#include "xStl/types.h"
#include "xStl/data/list.h"
#include "xStl/data/string.h"
#include "xStl/stream/basicIO.h"
#include "pe/section.h"
#include "pe/ntsectionheader.h"

/*
 * Returns the section which fully contains [rva, rva + length), or NULL.
 */
static inline cNtSectionHeader* rvaFindSection(const cList<cSectionPtr>& sections,
                                               uint64 rva,
                                               uint64 length)
{
    cList<cSectionPtr>::iterator i = sections.begin();
    for (; i != sections.end(); ++i)
    {
        cNtSectionHeader* section = (cNtSectionHeader*)((*i).getPointer());
        uint64 start = section->VirtualAddress;
        uint64 end   = start + section->SizeOfRawData;
        if ((rva >= start) && (rva < end) && (length <= end - rva))
            return section;
    }
    return NULL;
}

/*
 * Copies 'length' bytes at the RVA 'rva' into 'buffer'.
 */
static inline void rvaRead(const cList<cSectionPtr>& sections,
                           uint64 rva,
                           void* buffer,
                           uint length)
{
    if (length == 0)
        return;
    cNtSectionHeader* section = rvaFindSection(sections, rva, length);
    CHECK_MSG(section != NULL, "pe: RVA out of section bounds");

    cForkStreamPtr stream = section->getSectionContentAccesser()->fork();
    stream->seek(rva - section->VirtualAddress, basicInput::IO_SEEK_SET);
    stream->pipeRead(buffer, length);
}

/*
 * Reads a null terminated ASCII string at the RVA 'rva'. The string must end
 * inside the section which contains its first byte.
 */
static inline cString rvaReadString(const cList<cSectionPtr>& sections,
                                    uint64 rva)
{
    cString result;
    for (uint64 current = rva; ; current++)
    {
        char ch;
        rvaRead(sections, current, &ch, sizeof(ch));
        if (ch == 0)
            break;
        result += cString(ch);
    }
    return result;
}

/*
 * Reads one thunk (an entry of the ILT or the IAT) of PE32 (4 bytes) or
 * PE32+ (8 bytes) width.
 */
static inline uint64 rvaReadThunk(const cList<cSectionPtr>& sections,
                                  uint64 rva,
                                  bool is64bit)
{
    if (is64bit)
    {
        uint64 thunk = 0;
        rvaRead(sections, rva, &thunk, sizeof(thunk));
        return thunk;
    }

    uint32 thunk = 0;
    rvaRead(sections, rva, &thunk, sizeof(thunk));
    return thunk;
}

#endif // __TBA_PE_RVA_READER_H

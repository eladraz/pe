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

#include "pe/pePrecompiledHeaders.h"
/*
 * ntDirDelayImport.cpp
 *
 * Implementation file
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#include "xStl/types.h"
#include "xStl/data/list.h"
#include "xStl/data/string.h"
#include "xStl/except/exception.h"
#include "pe/section.h"
#include "pe/datastruct.h"
#include "pe/ntsectionheader.h"
#include "pe/ntheader.h"
#include "rvaReader.h"
#include "pe/ntDirDelayImport.h"

// Upper bound for the delay-load descriptors of one image
#define DELAY_MAX_MODULES 4096

/*
 * Converts a descriptor field to an RVA. Version 1 descriptors hold virtual
 * addresses, which are translated through the image base.
 */
static uint32 delayFieldToRva(uint32 value, bool rvaBased, uint64 imageBase)
{
    if (rvaBased)
        return value;
    CHECK_MSG((uint64)value >= imageBase, "delay import: address below the image base");
    uint64 rva = (uint64)value - imageBase;
    CHECK_MSG(rva <= 0xFFFFFFFFULL, "delay import: address out of range");
    return (uint32)rva;
}

/*
 * Reads the import names of one delay-loaded module. The ILT is the lookup
 * table; the IAT receives the resolved addresses and is only referenced.
 */
static void readDelayEntries(const cList<cSectionPtr>& sections,
                             uint32 lookupRva,
                             uint32 iatRva,
                             bool is64bit,
                             bool rvaBased,
                             uint64 imageBase,
                             cList<cNtDirImport::Entry>& entries)
{
    const uint64 thunkSize = is64bit ? sizeof(uint64) : sizeof(uint32);
    for (uint64 index = 0; ; index++)
    {
        uint64 thunk = rvaReadThunk(sections, lookupRva + index * thunkSize, is64bit);
        if (thunk == 0)
            break;

        cNtDirImport::Entry entry;
        entry.iatRva = (uint32)(iatRva + index * thunkSize);

        bool byOrdinal = is64bit ? (IMAGE_SNAP_BY_ORDINAL64(thunk) != 0) :
                                   (IMAGE_SNAP_BY_ORDINAL32(thunk) != 0);
        if (byOrdinal)
        {
            entry.byOrdinal = true;
            entry.ordinal  = (uint16)(thunk & 0xFFFF);
            entry.hint     = 0;
        } else
        {
            CHECK_MSG(thunk <= 0xFFFFFFFFULL, "delay import: name RVA out of range");
            // Version 1 thunks hold virtual addresses
            uint32 nameRva = delayFieldToRva((uint32)thunk, rvaBased, imageBase);

            entry.byOrdinal = false;
            entry.ordinal   = 0;
            uint16 hint = 0;
            rvaRead(sections, nameRva, &hint, sizeof(hint));
            entry.hint = hint;
            entry.name = rvaReadString(sections, (uint64)nameRva + sizeof(hint));
        }
        entries.append(entry);
    }
}

cNtDirDelayImport::cNtDirDelayImport()
{
}

cNtDirDelayImport::cNtDirDelayImport(const cNtHeader& header)
{
    readDirectory(header);
}

bool cNtDirDelayImport::isMyDir(uint directoryTypeIndex)
{
    return directoryTypeIndex == IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT;
}

void cNtDirDelayImport::readDirectory(const cNtHeader& header,
                                      uint directoryTypeIndex)
{
    if (directoryTypeIndex == UNKNOWNDIR)
        directoryTypeIndex = IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT;

    m_modules.removeAll();

    if (directoryTypeIndex >= header.OptionalHeader.NumberOfRvaAndSizes)
        return;

    const IMAGE_DATA_DIRECTORY& delayDirectory =
        header.OptionalHeader.DataDirectory[directoryTypeIndex];
    uint64 address = delayDirectory.VirtualAddress;
    uint64 size    = delayDirectory.Size;
    if ((address == 0) || (size == 0))
        return;

    cList<cSectionPtr> sections;
    CHECK_MSG(header.getSections(sections),
              "delay import: the NT header does not hold the sections");

    const bool is64bit = header.is64bit();
    const uint64 imageBase = header.getImageBase();

    // Walk the descriptors until the all-zero terminator. Every read is bounded
    // by the section that holds the table.
    for (uint64 offset = 0; ; offset += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR))
    {
        CHECK_MSG(m_modules.length() < DELAY_MAX_MODULES, "delay import: too many modules");

        IMAGE_DELAYLOAD_DESCRIPTOR descriptor;
        rvaRead(sections, address + offset, &descriptor, sizeof(descriptor));

        if ((descriptor.Attributes == 0) &&
            (descriptor.DllNameRVA == 0) &&
            (descriptor.ModuleHandleRVA == 0) &&
            (descriptor.ImportAddressTableRVA == 0) &&
            (descriptor.ImportNameTableRVA == 0) &&
            (descriptor.BoundImportAddressTableRVA == 0) &&
            (descriptor.UnloadInformationTableRVA == 0) &&
            (descriptor.TimeDateStamp == 0))
        {
            break;
        }

        bool rvaBased = (descriptor.Attributes & IMAGE_DELAYLOAD_DESCRIPTOR_ATTRIBUTE_RVA_BASED) != 0;
        uint32 nameRva = delayFieldToRva(descriptor.DllNameRVA, rvaBased, imageBase);
        uint32 iatRva  = delayFieldToRva(descriptor.ImportAddressTableRVA, rvaBased, imageBase);
        uint32 intRva  = delayFieldToRva(descriptor.ImportNameTableRVA, rvaBased, imageBase);
        CHECK_MSG(nameRva != 0, "delay import: module without a name");
        CHECK_MSG(iatRva != 0, "delay import: module without an IAT");
        CHECK_MSG(intRva != 0, "delay import: module without an ILT");

        Module module;
        module.name = rvaReadString(sections, nameRva);
        module.attributes = descriptor.Attributes;
        module.importAddressTableRva = iatRva;
        module.importNameTableRva = intRva;
        module.boundImportAddressTableRva = descriptor.BoundImportAddressTableRVA;
        module.unloadInformationTableRva = descriptor.UnloadInformationTableRVA;
        module.timeDateStamp = descriptor.TimeDateStamp;
        readDelayEntries(sections, intRva, iatRva, is64bit, rvaBased, imageBase,
                         module.entries);

        m_modules.append(module);
    }
}

const cList<cNtDirDelayImport::Module>& cNtDirDelayImport::getModules() const
{
    return m_modules;
}

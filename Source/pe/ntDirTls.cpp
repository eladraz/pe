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
 * ntDirTls.cpp
 *
 * Implementation file
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/data/list.h"
#include "xStl/except/exception.h"
#include "pe/section.h"
#include "pe/datastruct.h"
#include "pe/ntsectionheader.h"
#include "pe/ntheader.h"
#include "pe/resourceReader.h"
#include "rvaReader.h"
#include "pe/ntDirTls.h"

// Size of IMAGE_TLS_DIRECTORY32 and IMAGE_TLS_DIRECTORY64
#define TLS_DIRECTORY32_SIZE 24
#define TLS_DIRECTORY64_SIZE 40

/*
 * Reads a 64 bit little-endian value.
 */
static uint64 readUint64(cResourceReader& reader)
{
    uint64 low  = reader.readUint32();
    uint64 high = reader.readUint32();
    return low | (high << 32);
}

cNtDirTls::cNtDirTls()
    : m_present(false), m_is64bit(false), m_startAddressOfRawData(0),
      m_endAddressOfRawData(0), m_addressOfIndex(0), m_addressOfCallBacks(0),
      m_sizeOfZeroFill(0), m_characteristics(0)
{
}

cNtDirTls::cNtDirTls(const cNtHeader& header)
    : m_present(false), m_is64bit(false), m_startAddressOfRawData(0),
      m_endAddressOfRawData(0), m_addressOfIndex(0), m_addressOfCallBacks(0),
      m_sizeOfZeroFill(0), m_characteristics(0)
{
    readDirectory(header);
}

bool cNtDirTls::isMyDir(uint directoryTypeIndex)
{
    return directoryTypeIndex == IMAGE_DIRECTORY_ENTRY_TLS;
}

void cNtDirTls::readDirectory(const cNtHeader& header, uint directoryTypeIndex)
{
    if (directoryTypeIndex == UNKNOWNDIR)
        directoryTypeIndex = IMAGE_DIRECTORY_ENTRY_TLS;

    m_present = false;
    m_callbacks.changeSize(0);

    if (directoryTypeIndex >= header.OptionalHeader.NumberOfRvaAndSizes)
        return;

    const IMAGE_DATA_DIRECTORY& tlsDirectory =
        header.OptionalHeader.DataDirectory[directoryTypeIndex];
    uint64 address = tlsDirectory.VirtualAddress;
    if (address == 0)
        return;

    cList<cSectionPtr> sections;
    CHECK_MSG(header.getSections(sections),
              "TLS: the NT header does not hold the sections");

    m_is64bit = header.is64bit();
    const uint64 imageBase = header.getImageBase();
    const uint size = m_is64bit ? TLS_DIRECTORY64_SIZE : TLS_DIRECTORY32_SIZE;

    cArray<uint8> bytes(size);
    rvaRead(sections, address, bytes.getBuffer(), size);
    cResourceReader reader(bytes.getBuffer(), size);

    if (m_is64bit)
    {
        m_startAddressOfRawData = readUint64(reader);
        m_endAddressOfRawData   = readUint64(reader);
        m_addressOfIndex        = readUint64(reader);
        m_addressOfCallBacks    = readUint64(reader);
    } else
    {
        m_startAddressOfRawData = reader.readUint32();
        m_endAddressOfRawData   = reader.readUint32();
        m_addressOfIndex        = reader.readUint32();
        m_addressOfCallBacks    = reader.readUint32();
    }
    m_sizeOfZeroFill  = reader.readUint32();
    m_characteristics = reader.readUint32();
    m_present = true;

    // The callback table is a zero terminated array of pointers, outside the
    // directory. Its virtual address is translated to an RVA.
    if (m_addressOfCallBacks == 0)
        return;
    CHECK_MSG(m_addressOfCallBacks >= imageBase, "TLS: callback table below the image base");
    uint64 tableRva = m_addressOfCallBacks - imageBase;
    const uint pointerSize = m_is64bit ? sizeof(uint64) : sizeof(uint32);
    for (uint i = 0; ; i++)
    {
        CHECK_MSG(i < MAX_CALLBACKS, "TLS: too many callbacks");
        uint64 callback = 0;
        if (m_is64bit)
            rvaRead(sections, tableRva + i * pointerSize, &callback, sizeof(uint64));
        else
        {
            uint32 callback32 = 0;
            rvaRead(sections, tableRva + i * pointerSize, &callback32, sizeof(uint32));
            callback = callback32;
        }
        if (callback == 0)
            break;
        m_callbacks.append(callback);
    }
}

bool cNtDirTls::isPresent() const
{
    return m_present;
}

bool cNtDirTls::is64bit() const
{
    return m_is64bit;
}

uint64 cNtDirTls::getStartAddressOfRawData() const
{
    return m_startAddressOfRawData;
}

uint64 cNtDirTls::getEndAddressOfRawData() const
{
    return m_endAddressOfRawData;
}

uint64 cNtDirTls::getAddressOfIndex() const
{
    return m_addressOfIndex;
}

uint64 cNtDirTls::getAddressOfCallBacks() const
{
    return m_addressOfCallBacks;
}

uint32 cNtDirTls::getSizeOfZeroFill() const
{
    return m_sizeOfZeroFill;
}

uint32 cNtDirTls::getCharacteristics() const
{
    return m_characteristics;
}

const cArray<uint64>& cNtDirTls::getCallbacks() const
{
    return m_callbacks;
}

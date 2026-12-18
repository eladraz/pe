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
 * ntDirExport.cpp
 *
 * Implementation file
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/data/list.h"
#include "xStl/data/string.h"
#include "xStl/data/datastream.h"
#include "xStl/stream/basicIO.h"
#include "xStl/stream/stringerStream.h"
#include "pe/section.h"
#include "pe/datastruct.h"
#include "pe/ntheader.h"
#include "pe/ntDirExport.h"

cNtDirExport::cNtDirExport()
{
}

cNtDirExport::cNtDirExport(const cNtHeader& header)
{
    readDirectory(header);
}

bool cNtDirExport::isMyDir(uint directoryTypeIndex)
{
    return directoryTypeIndex == IMAGE_DIRECTORY_ENTRY_EXPORT;
}

void cNtDirExport::readDirectory(const cNtHeader& header,
                                 uint directoryTypeIndex)
{
    if (directoryTypeIndex == UNKNOWNDIR)
        directoryTypeIndex = IMAGE_DIRECTORY_ENTRY_EXPORT;

    const IMAGE_DATA_DIRECTORY& exportDirectory =
        header.OptionalHeader.DataDirectory[directoryTypeIndex];
    uint size    = exportDirectory.Size;
    uint address = exportDirectory.VirtualAddress;
    CHECK_MSG(size != 0, ".edata cannot be founded!!!");

    cVirtualMemoryAccesserPtr mem = header.getPeMemory();
    cMemoryAccesserStream newStream(mem, address, address + size);
    read(newStream, address, header.OptionalHeader.AddressOfEntryPoint);
}

void cNtDirExport::read(basicInput& stream,
                        addressNumericValue imageBase,
                        addressNumericValue entryPoint)
{
    // Save the root pointer
    uint mpos = stream.getPointer();

    // Delete all the previous functions
    m_exportFunctions.changeSize(0);

    // Read the IMAGE_EXPORT_DIRECTORY data
    stream.pipeRead(&m_exportDirectory, sizeof(m_exportDirectory));

    // Reading the module name
    stream.seek(mpos + (m_exportDirectory.Name - imageBase),
                basicInput::IO_SEEK_SET);
    m_moduleName = stream.readAsciiNullString();

    // The export address table has NumberOfFunctions entries, indexed by the
    // biased ordinal (ordinal - OrdinalBase). The name pointer and name ordinal
    // tables have NumberOfNames entries each. As in the Windows loader, the two
    // name tables are read only when NumberOfNames is not 0: a module that
    // exports by ordinal alone may leave AddressOfNames and AddressOfNameOrdinals
    // pointing at nothing (or at unrelated data), and they are never consulted.
    const uint numberOfFunctions = m_exportDirectory.NumberOfFunctions;
    const uint numberOfNames = m_exportDirectory.NumberOfNames;
    const uint16 ordinalBase = (uint16)m_exportDirectory.Base;
    uint tableSize = numberOfFunctions;
    if (entryPoint)
        tableSize++;

    // Initialise every entry: an ordinal-only export has no name.
    m_exportFunctions.changeSize(tableSize);
    uint i;
    for (i = 0; i < tableSize; i++)
    {
        m_exportFunctions[i].m_isName = false;
        m_exportFunctions[i].m_ordinal = (uint16)(ordinalBase + i);
        m_exportFunctions[i].m_isForwarder = false;
    }

    // Read the name pointers and the name ordinals (index into the address table).
    cSArray<uint32> namePointers(numberOfNames);
    cSArray<uint16> nameOrdinals(numberOfNames);
    if (numberOfNames != 0)
    {
        stream.seek(mpos + (m_exportDirectory.AddressOfNameOrdinals - imageBase),
                    basicInput::IO_SEEK_SET);
        for (i = 0; i < numberOfNames; i++)
            stream.streamReadUint16(nameOrdinals[i]);

        stream.seek(mpos + (m_exportDirectory.AddressOfNames - imageBase),
                    basicInput::IO_SEEK_SET);
        for (i = 0; i < numberOfNames; i++)
            stream.streamReadUint32(namePointers[i]);
    }

    // Read the real names. A name whose ordinal index is outside the address
    // table is not an export (the loader does not find it), so it is skipped.
    for (i = 0; i < numberOfNames; i++)
    {
        const uint index = nameOrdinals[i];
        if (index >= numberOfFunctions)
            continue;
        stream.seek(mpos + (namePointers[i] - imageBase), basicInput::IO_SEEK_SET);
        m_exportFunctions[index].m_isName = true;
        m_exportFunctions[index].m_name = stream.readAsciiNullString();
    }

    // Read the address for the functions. An address inside the export
    // directory is a forwarder: it points to a "module.function" string.
    const uint64 directorySize = stream.length();
    const uint tableStart = mpos + (m_exportDirectory.AddressOfFunctions - imageBase);
    for (i = 0; i < numberOfFunctions; i++)
    {
        // The export addresses are 32 bit RVAs for both PE32 and PE32+
        stream.seek(tableStart + i * sizeof(uint32), basicInput::IO_SEEK_SET);
        uint32 address = 0;
        stream.streamReadUint32(address);
        m_exportFunctions[i].m_address =
                       remoteAddressNumericValue(address, REMOTE_ADDRESS_32BIT);

        m_exportFunctions[i].m_isForwarder = false;
        if ((address != 0) && (address >= imageBase) &&
            ((uint64)address - imageBase < directorySize))
        {
            m_exportFunctions[i].m_isForwarder = true;
            stream.seek(mpos + (address - imageBase), basicInput::IO_SEEK_SET);
            m_exportFunctions[i].m_forwarder = stream.readAsciiNullString();
        }
    }

    // Add the entry point, if it exists
    if (entryPoint)
    {
        m_exportFunctions[tableSize - 1].m_isForwarder = false;
        m_exportFunctions[tableSize - 1].m_isName = true;
        m_exportFunctions[tableSize - 1].m_name = ENTRYPOINT_NAME;
        m_exportFunctions[tableSize - 1].m_address = entryPoint;
    }
}

const cNtDirExport::ExportTable& cNtDirExport::getExportArray() const
{
    return m_exportFunctions;
}

bool cNtDirExport::cExportEntrie::isValid() const
{
    return true;
}

void cNtDirExport::cExportEntrie::serialize(basicOutput& stream) const
{
    stream.streamWriteRemoteAddress(m_address);
    if (m_isName)
    {
        // isname = true
        stream.streamWriteUint8(1);
        stream.writeAsciiNullString(m_name);
    } else
        // isname = false
        stream.streamWriteUint8(0);

    // Encode the oridinal number
    stream.streamWriteUint16(m_ordinal);
}

void cNtDirExport::cExportEntrie::deserialize(basicInput& stream)
{
    m_address = stream.streamReadRemoteAddress();
    uint8 isName;
    stream.streamReadUint8(isName);
    m_isName = (isName == 1);
    if (m_isName)
    {
        // Read a string
        m_name = stream.readAsciiNullString();
    } else
        // Remove the old name
        m_name = cString();

    // Decode the oridinal
    stream.streamReadUint16(m_ordinal);
}

bool cNtDirExport::cExportEntrie::operator > (const cNtDirExport::cExportEntrie &other) const
{
    return (this->m_address > other.m_address);
}

#ifdef PE_TRACE
cStringerStream& operator << (cStringerStream& out,
                              const cNtDirExport& _export)
{
    out << "_export table for " << _export.m_moduleName << endl;
    out << "=================" << cString::dup(cString("="), _export.m_moduleName.length())
        << endl << endl;

    out << "Characteristics:       " << HEXDWORD(_export.m_exportDirectory.Characteristics) << endl;
    out << "TimeDateStamp:         " << HEXDWORD(_export.m_exportDirectory.TimeDateStamp)   << endl;
    out << "Version:               " << (uint)_export.m_exportDirectory.MajorVersion << '.' << (uint)_export.m_exportDirectory.MinorVersion << endl;
    out << "Name:                  " << HEXDWORD(_export.m_exportDirectory.Name) << endl;
    out << "Base:                  " << HEXDWORD(_export.m_exportDirectory.Base) << endl;
    out << "NumberOfFunctions:     " << (uint)_export.m_exportDirectory.NumberOfFunctions << endl;
    out << "NumberOfNames:         " << (uint)_export.m_exportDirectory.NumberOfNames << endl;
    out << "AddressOfFunctions:    " << HEXDWORD(_export.m_exportDirectory.AddressOfFunctions)    << endl;
    out << "AddressOfNames:        " << HEXDWORD(_export.m_exportDirectory.AddressOfNames)        << endl;
    out << "AddressOfNameOrdinals: " << HEXDWORD(_export.m_exportDirectory.AddressOfNameOrdinals) << endl;

    out << endl << endl;

    /* Print all the functions at the _export directory */
    for (uint i = 0; i < _export.m_exportFunctions.getSize(); i++)
    {
        out << "  "    << HEXREMOTEADDRESS(_export.m_exportFunctions[i].m_address)
            << "     " << HEXWORD (_export.m_exportFunctions[i].m_ordinal)
            << "  ";

        if (_export.m_exportFunctions[i].m_isName)
            out << _export.m_exportFunctions[i].m_name;

        out << endl;
    }

    return out;
}
#endif

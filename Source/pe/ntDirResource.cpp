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
 * ntDirResource.cpp
 *
 * Implementation file
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/data/list.h"
#include "xStl/except/exception.h"
#include "xStl/stream/basicIO.h"
#include "pe/section.h"
#include "pe/datastruct.h"
#include "pe/ntsectionheader.h"
#include "pe/ntheader.h"
#include "pe/resourceReader.h"
#include "rvaReader.h"
#include "pe/ntDirResource.h"

// Size of IMAGE_RESOURCE_DIRECTORY, IMAGE_RESOURCE_DIRECTORY_ENTRY and
// IMAGE_RESOURCE_DATA_ENTRY
#define RES_DIR_HEADER_SIZE  16
#define RES_DIR_ENTRY_SIZE    8
#define RES_DATA_ENTRY_SIZE  16

// Bit set in a directory entry name when it is a name (string) offset
#define RES_NAME_IS_STRING   0x80000000UL
// Bit set in a directory entry offset when it points to a sub directory
#define RES_DATA_IS_DIRECTORY 0x80000000UL

// Upper bound for the directory size. Real directories are far smaller.
#define RES_MAX_DIRECTORY_SIZE (64UL * 1024 * 1024)

/*
 * One raw IMAGE_RESOURCE_DIRECTORY_ENTRY.
 */
struct RawResEntry {
    uint32 nameOrId;
    uint32 target;
};

/*
 * Reads the directory header at 'dirOffset' and its entries. The directory
 * must fit inside the buffer.
 */
static void readRawEntries(cResourceReader& reader,
                           uint32 dirOffset,
                           cArray<RawResEntry>& entries)
{
    reader.seek(dirOffset);
    reader.skip(12); // Characteristics, TimeDateStamp, MajorVersion, MinorVersion
    uint named = reader.readUint16();
    uint ids   = reader.readUint16();
    uint count = named + ids;

    // Check the whole entry table before allocating it
    CHECK_MSG((uint64)dirOffset + RES_DIR_HEADER_SIZE + count * RES_DIR_ENTRY_SIZE <=
              (uint64)reader.size(), "resource: directory entries outside the directory");

    entries.changeSize(count);
    for (uint i = 0; i < count; i++)
    {
        entries[i].nameOrId = reader.readUint32();
        entries[i].target   = reader.readUint32();
    }
}

/*
 * Converts the name or ID field of a raw entry. A name is read from the
 * directory (its offset is relative to the start of the directory).
 */
static cNtDirResource::Id readResId(cResourceReader& reader, uint32 nameOrId)
{
    cNtDirResource::Id result;
    if ((nameOrId & RES_NAME_IS_STRING) == 0)
    {
        result = cNtDirResource::Id::fromId((uint16)(nameOrId & 0xFFFF));
        return result;
    }

    reader.seek(nameOrId & ~RES_NAME_IS_STRING);
    uint length = reader.readUint16();
    result.isString = true;
    reader.readWideChars(result.name, length);
    return result;
}

cNtDirResource::Id::Id()
    : isString(false), id(0)
{
}

cNtDirResource::Id cNtDirResource::Id::fromId(uint16 id)
{
    Id result;
    result.isString = false;
    result.id = id;
    return result;
}

cNtDirResource::Id cNtDirResource::Id::fromAscii(const char* name)
{
    Id result;
    result.isString = true;
    uint length = 0;
    while (name[length] != 0)
        length++;
    result.name.changeSize(length);
    for (uint i = 0; i < length; i++)
        result.name[i] = (uint16)(uint8)name[i];
    return result;
}

/*
 * Upper-cases an ASCII letter. Other UTF-16 code units are kept as they are.
 */
static uint16 toUpperAscii(uint16 ch)
{
    if ((ch >= 'a') && (ch <= 'z'))
        return (uint16)(ch - ('a' - 'A'));
    return ch;
}

bool cNtDirResource::Id::operator == (const Id& other) const
{
    if (isString != other.isString)
        return false;
    if (!isString)
        return id == other.id;

    if (name.getSize() != other.name.getSize())
        return false;
    for (uint i = 0; i < name.getSize(); i++)
    {
        if (toUpperAscii(name[i]) != toUpperAscii(other.name[i]))
            return false;
    }
    return true;
}

bool cNtDirResource::Id::operator != (const Id& other) const
{
    return !(*this == other);
}

cNtDirResource::cNtDirResource()
{
}

cNtDirResource::cNtDirResource(const cNtHeader& header)
{
    readDirectory(header);
}

bool cNtDirResource::isMyDir(uint directoryTypeIndex)
{
    return directoryTypeIndex == IMAGE_DIRECTORY_ENTRY_RESOURCE;
}

void cNtDirResource::readDirectory(const cNtHeader& header,
                                   uint directoryTypeIndex)
{
    if (directoryTypeIndex == UNKNOWNDIR)
        directoryTypeIndex = IMAGE_DIRECTORY_ENTRY_RESOURCE;

    m_types.removeAll();

    if (directoryTypeIndex >= header.OptionalHeader.NumberOfRvaAndSizes)
        return;

    const IMAGE_DATA_DIRECTORY& resDirectory =
        header.OptionalHeader.DataDirectory[directoryTypeIndex];
    uint64 address = resDirectory.VirtualAddress;
    uint64 size    = resDirectory.Size;
    if ((address == 0) || (size == 0))
        return;

    CHECK_MSG(size >= RES_DIR_HEADER_SIZE, "resource: directory too small");
    CHECK_MSG(size <= RES_MAX_DIRECTORY_SIZE, "resource: directory too large");

    cList<cSectionPtr> sections;
    CHECK_MSG(header.getSections(sections),
              "resource: the NT header does not hold the sections");

    // Copy the whole directory. Every offset inside the tree is relative to
    // its start, so the parsing below is bounded by this buffer.
    cArray<uint8> buffer((uint)size);
    rvaRead(sections, address, buffer.getBuffer(), (uint)size);
    cResourceReader reader(buffer.getBuffer(), (uint)size);

    // The tree has exactly three levels: type -> name -> language -> data.
    // Each level is read by its own loop, so the depth is bounded by design
    // and a directory entry cannot point back to an upper level.
    uint64 leafCount = 0;
    cArray<RawResEntry> types;
    readRawEntries(reader, 0, types);
    for (uint t = 0; t < types.getSize(); t++)
    {
        CHECK_MSG(types[t].target & RES_DATA_IS_DIRECTORY,
                  "resource: type entry is not a directory");
        TypeNode typeNode;
        typeNode.type = readResId(reader, types[t].nameOrId);

        cArray<RawResEntry> names;
        readRawEntries(reader, types[t].target & ~RES_DATA_IS_DIRECTORY, names);
        for (uint n = 0; n < names.getSize(); n++)
        {
            CHECK_MSG(names[n].target & RES_DATA_IS_DIRECTORY,
                      "resource: name entry is not a directory");
            NameNode nameNode;
            nameNode.name = readResId(reader, names[n].nameOrId);

            cArray<RawResEntry> languages;
            readRawEntries(reader, names[n].target & ~RES_DATA_IS_DIRECTORY,
                           languages);
            for (uint l = 0; l < languages.getSize(); l++)
            {
                CHECK_MSG((languages[l].target & RES_DATA_IS_DIRECTORY) == 0,
                          "resource: data entry above the language level");

                LanguageNode languageNode;
                languageNode.language = readResId(reader, languages[l].nameOrId);

                uint32 dataOffset = languages[l].target;
                CHECK_MSG((uint64)dataOffset + RES_DATA_ENTRY_SIZE <= (uint64)reader.size(),
                          "resource: data entry outside the directory");
                reader.seek(dataOffset);
                languageNode.data.rva      = reader.readUint32();
                languageNode.data.size     = reader.readUint32();
                languageNode.data.codePage = reader.readUint32();
                reader.readUint32(); // Reserved

                // The data must lie inside a section of the image. Check it
                // before allocating, the size comes from the file.
                CHECK_MSG(languageNode.data.size == 0 ||
                          rvaFindSection(sections, languageNode.data.rva,
                                         languageNode.data.size) != NULL,
                          "resource: data outside the image sections");
                languageNode.data.bytes.changeSize(languageNode.data.size);
                rvaRead(sections, languageNode.data.rva,
                        languageNode.data.bytes.getBuffer(),
                        languageNode.data.size);

                // Shared subdirectories could multiply the work; a real
                // directory has one data entry per 16 bytes at the most
                CHECK_MSG(++leafCount <= size / RES_DATA_ENTRY_SIZE,
                          "resource: too many data entries");
                nameNode.languages.append(languageNode);
            }
            typeNode.names.append(nameNode);
        }
        m_types.append(typeNode);
    }
}

const cList<cNtDirResource::TypeNode>& cNtDirResource::getTypes() const
{
    return m_types;
}

const cNtDirResource::TypeNode* cNtDirResource::findType(const Id& type) const
{
    cList<TypeNode>::iterator i = m_types.begin();
    for (; i != m_types.end(); ++i)
    {
        if ((*i).type == type)
            return &(*i);
    }
    return NULL;
}

const cNtDirResource::NameNode* cNtDirResource::findName(const Id& type,
                                                         const Id& name) const
{
    const TypeNode* typeNode = findType(type);
    if (typeNode == NULL)
        return NULL;

    cList<NameNode>::iterator i = typeNode->names.begin();
    for (; i != typeNode->names.end(); ++i)
    {
        if ((*i).name == name)
            return &(*i);
    }
    return NULL;
}

const cNtDirResource::Data* cNtDirResource::lookup(const Id& type,
                                                   const Id& name,
                                                   const Id& language) const
{
    const NameNode* nameNode = findName(type, name);
    if (nameNode == NULL)
        return NULL;

    cList<LanguageNode>::iterator i = nameNode->languages.begin();
    for (; i != nameNode->languages.end(); ++i)
    {
        if ((*i).language == language)
            return &(*i).data;
    }
    return NULL;
}

const cNtDirResource::Data* cNtDirResource::lookupLanguage(
                                    const Id& type,
                                    const Id& name,
                                    uint16 preferredLanguage) const
{
    const NameNode* nameNode = findName(type, name);
    if (nameNode == NULL || nameNode->languages.isEmpty())
        return NULL;

    Id exact = Id::fromId(preferredLanguage);
    Id neutral = Id::fromId(LANG_NEUTRAL_ID);

    // Order: exact language, same primary language (en-GB for en-US),
    // neutral, the first one
    const LanguageNode* neutralNode = NULL;
    const LanguageNode* primaryNode = NULL;
    cList<LanguageNode>::iterator i = nameNode->languages.begin();
    for (; i != nameNode->languages.end(); ++i)
    {
        if ((*i).language == exact)
            return &(*i).data;
        if (primaryNode == NULL && !(*i).language.isString &&
            ((*i).language.id & 0x3FF) == (preferredLanguage & 0x3FF) &&
            (preferredLanguage & 0x3FF) != 0)
            primaryNode = &(*i);
        if (neutralNode == NULL && (*i).language == neutral)
            neutralNode = &(*i);
    }
    if (primaryNode != NULL)
        return &primaryNode->data;
    if (neutralNode != NULL)
        return &neutralNode->data;
    return &(*nameNode->languages.begin()).data;
}

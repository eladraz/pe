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
 * ntDirResource.h
 *
 * Operation over the PE resource directory (IMAGE_DIRECTORY_ENTRY_RESOURCE).
 *
 * The directory is a three level tree: type, name and language. Each level is
 * an integer ID or a UTF-16 name. The whole directory is copied out of the
 * image and every resource data entry is copied as well, so the tree does not
 * depend on the image after it is read.
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#ifndef __TBA_PE_NT_DIRECTORY_RESOURCE_H
#define __TBA_PE_NT_DIRECTORY_RESOURCE_H

#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/data/list.h"
#include "pe/ntdir.h"
#include "pe/ntheader.h"

class cNtDirResource : public cNtDirectory {
public:
    // Predefined resource types (the RT_* values of winuser.h)
    enum {
        RESTYPE_CURSOR        = 1,
        RESTYPE_BITMAP        = 2,
        RESTYPE_ICON          = 3,
        RESTYPE_MENU          = 4,
        RESTYPE_DIALOG        = 5,
        RESTYPE_STRING        = 6,
        RESTYPE_FONTDIR       = 7,
        RESTYPE_FONT          = 8,
        RESTYPE_ACCELERATOR   = 9,
        RESTYPE_RCDATA        = 10,
        RESTYPE_MESSAGETABLE  = 11,
        RESTYPE_GROUP_CURSOR  = 12,
        RESTYPE_GROUP_ICON    = 14,
        RESTYPE_VERSION       = 16,
        RESTYPE_DLGINCLUDE    = 17,
        RESTYPE_PLUGPLAY      = 19,
        RESTYPE_VXD           = 20,
        RESTYPE_ANICURSOR     = 21,
        RESTYPE_ANIICON       = 22,
        RESTYPE_HTML          = 23,
        RESTYPE_MANIFEST      = 24
    };

    // The neutral language (LANG_NEUTRAL, primary language 0)
    enum { LANG_NEUTRAL_ID = 0 };

    /*
     * One level of the tree: an integer ID or a UTF-16 name.
     */
    struct Id {
        Id();

        // Build an integer ID
        static Id fromId(uint16 id);

        // Build a name from ASCII characters (convenience for tools and tests)
        static Id fromAscii(const char* name);

        // Names compare case-insensitively for ASCII letters, as Windows does
        bool operator == (const Id& other) const;
        bool operator != (const Id& other) const;

        // True for a name, false for an integer ID
        bool isString;
        // The integer ID. Valid when isString is false
        uint16 id;
        // The UTF-16 code units of the name, without terminator. Valid when
        // isString is true
        cArray<uint16> name;
    };

    /*
     * The leaf of the tree: IMAGE_RESOURCE_DATA_ENTRY and its copied bytes.
     */
    struct Data {
        // The RVA and the size of the data inside the image
        uint32 rva;
        uint32 size;
        // The code page of the data (typically 1252 or 1200)
        uint32 codePage;
        // A copy of the 'size' bytes of the data
        cArray<uint8> bytes;
    };

    // The language level
    struct LanguageNode {
        Id language;
        Data data;
    };

    // The name level
    struct NameNode {
        Id name;
        cList<LanguageNode> languages;
    };

    // The type level
    struct TypeNode {
        Id type;
        cList<NameNode> names;
    };

    /*
     * Default constructor. Creates an empty resource tree.
     */
    cNtDirResource();

    /*
     * Read the resource directory of a PE image.
     *
     * Throw cException if the directory is malformed: a directory or data
     * entry outside the image, a data entry above the language level, a
     * truncated entry, or a name that runs past the directory.
     */
    cNtDirResource(const cNtHeader& header);

    /*
     * See cNtDirectory::isMyDir
     * Return true on the IMAGE_DIRECTORY_ENTRY_RESOURCE
     */
    virtual bool isMyDir(uint directoryTypeIndex);

    /*
     * See cNtDirectory::readDirectory
     *
     * An image without a resource directory yields an empty tree.
     */
    virtual void readDirectory(const cNtHeader& image,
                               uint directoryTypeIndex = UNKNOWNDIR);

    // All the types, in directory order
    const cList<TypeNode>& getTypes() const;

    // Returns the type node, or NULL when the type does not exist
    const TypeNode* findType(const Id& type) const;

    // Returns the name node, or NULL when the type or the name does not exist
    const NameNode* findName(const Id& type, const Id& name) const;

    /*
     * Exact lookup of (type, name, language). Returns NULL if not found.
     */
    const Data* lookup(const Id& type, const Id& name, const Id& language) const;

    /*
     * Lookup of (type, name) with a language preference, the way the loader
     * picks a resource: the exact language, then the neutral language, then the
     * first language of the name. Returns NULL if the name does not exist.
     */
    const Data* lookupLanguage(const Id& type, const Id& name,
                               uint16 preferredLanguage) const;

private:
    // Deny copy-constructor and operator =
    cNtDirResource(const cNtDirResource& other);
    cNtDirResource& operator = (const cNtDirResource& other);

    // The resource types
    cList<TypeNode> m_types;
};

#endif // __TBA_PE_NT_DIRECTORY_RESOURCE_H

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
 * peTests.cpp
 *
 * Tests of the pe library on our own fixtures. The fixtures are built from
 * the .rc files in tests/resources, built by tests/resources/run.sh (llvm-rc,
 * lld-link).
 *
 * Usage: peTests <fixture.exe> <workdir>
 *   <workdir> receives the malformed copies that the tests make.
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/data/list.h"
#include "xStl/except/exception.h"
#include "xStl/stream/fileStream.h"
#include "xStl/stream/ioStream.h"
#include "pe/dosheader.h"
#include "pe/ntheader.h"
#include "pe/ntsectionheader.h"
#include "pe/ntDirResource.h"
#include "pe/resourceFormats.h"
#include "pe/ntDirImport.h"
#include "pe/ntDirDelayImport.h"
#include "pe/ntDirExport.h"
#include "pe/ntDirTls.h"

static int g_failures = 0;

#define EXPECT(cond)                                                       \
    do {                                                                   \
        if (!(cond)) {                                                     \
            cout << "FAIL line " << __LINE__ << ": " << #cond << endl;     \
            g_failures++;                                                  \
        }                                                                  \
    } while (0)

/*
 * Reads a whole file. Returns false if it cannot be opened.
 */
static bool readFile(const char* path, cArray<uint8>& data)
{
    FILE* f = fopen(path, "rb");
    if (f == NULL)
        return false;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    data.changeSize((uint)size);
    size_t got = fread(data.getBuffer(), 1, (size_t)size, f);
    fclose(f);
    return got == (size_t)size;
}

static bool writeFile(const char* path, const cArray<uint8>& data)
{
    FILE* f = fopen(path, "wb");
    if (f == NULL)
        return false;
    size_t put = fwrite(data.getBuffer(), 1, data.getSize(), f);
    fclose(f);
    return put == data.getSize();
}

static uint32 getUint32(const cArray<uint8>& data, uint offset)
{
    return (uint32)data[offset] | ((uint32)data[offset + 1] << 8) |
           ((uint32)data[offset + 2] << 16) | ((uint32)data[offset + 3] << 24);
}

static void putUint32(cArray<uint8>& data, uint offset, uint32 value)
{
    for (uint i = 0; i < 4; i++)
        data[offset + i] = (uint8)(value >> (8 * i));
}

/*
 * Returns the file offset of the resource directory of a PE file on disk.
 */
static uint resourceFileOffset(const cNtHeader& nt)
{
    const IMAGE_DATA_DIRECTORY& dir =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    cList<cSectionPtr> sections;
    nt.getSections(sections);
    cList<cSectionPtr>::iterator i = sections.begin();
    for (; i != sections.end(); ++i)
    {
        cNtSectionHeader* s = (cNtSectionHeader*)((*i).getPointer());
        if (dir.VirtualAddress >= s->VirtualAddress &&
            dir.VirtualAddress < s->VirtualAddress + s->SizeOfRawData)
        {
            return s->PointerToRawData + (dir.VirtualAddress - s->VirtualAddress);
        }
    }
    return 0;
}

/*
 * Returns the file offset of the subdirectory of the entry with the integer ID
 * 'id' in the directory at the file offset 'dir'. Entry offsets are relative
 * to the resource root 'root' (a file offset). Returns 0 if there is none.
 */
static uint subdirOfId(const cArray<uint8>& bytes, uint dir, uint16 id,
                       uint root)
{
    uint named = bytes[dir + 12] | (bytes[dir + 13] << 8);
    uint ids   = bytes[dir + 14] | (bytes[dir + 15] << 8);
    for (uint i = 0; i < named + ids; i++)
    {
        uint entry = dir + 16 + i * 8;
        uint32 nameOrId = getUint32(bytes, entry);
        if ((nameOrId & 0x80000000UL) == 0 && (nameOrId & 0xFFFF) == id)
            return root + (getUint32(bytes, entry + 4) & 0x7FFFFFFF);
    }
    return 0;
}

static bool bytesEqual(const cArray<uint8>& bytes, const char* text)
{
    uint length = (uint)strlen(text);
    if (bytes.getSize() != length)
        return false;
    for (uint i = 0; i < length; i++)
        if (bytes[i] != (uint8)text[i])
            return false;
    return true;
}

/*
 * Returns true if reading the resource directory of 'nt' throws.
 */
static bool readRejected(cNtHeader& nt)
{
    try
    {
        cNtDirResource resources;
        resources.readDirectory(nt);
    }
    catch (...)
    {
        return true;
    }
    return false;
}

/*
 * Loads a PE file from disk and returns true if its resource directory is
 * rejected. The NT header itself must load: the rejection comes from the
 * resource parser.
 */
static bool fileRejected(const char* path)
{
    cFileStream stream(path);
    cDosHeader dos(stream, false);
    stream.seek(dos.e_lfanew, basicInput::IO_SEEK_SET);
    cNtHeader nt(stream);
    return readRejected(nt);
}

/*
 * Like fileRejected, but also accepts a rejection of the NT header itself.
 */
static bool truncatedRejected(const char* path)
{
    try
    {
        return fileRejected(path);
    }
    catch (...)
    {
        return true;
    }
}

typedef cNtDirResource Res;

/*
 * Lookup and enumeration on the fixture.
 */
static void testLookup(const cNtHeader& nt)
{
    Res resources;
    resources.readDirectory(nt);

    Res::Id rcdata = Res::Id::fromId(Res::RESTYPE_RCDATA);
    Res::Id id100  = Res::Id::fromId(100);
    Res::Id en     = Res::Id::fromId(0x409);
    Res::Id de     = Res::Id::fromId(0x407);
    Res::Id fr     = Res::Id::fromId(0x40C);
    Res::Id named  = Res::Id::fromAscii("MYDATA");

    EXPECT(resources.getTypes().length() == 11);
    EXPECT(resources.findType(rcdata) != NULL);
    EXPECT(resources.findType(Res::Id::fromId(Res::RESTYPE_MENU)) != NULL);
    EXPECT(resources.findType(Res::Id::fromId(99)) == NULL);
    EXPECT(resources.findName(rcdata, id100) != NULL);
    EXPECT(resources.findName(rcdata, Res::Id::fromId(7)) == NULL);

    const Res::Data* data = resources.lookup(rcdata, id100, en);
    EXPECT(data != NULL && bytesEqual(data->bytes, "english"));
    EXPECT(data != NULL && data->codePage == 0);

    data = resources.lookup(rcdata, id100, de);
    EXPECT(data != NULL && bytesEqual(data->bytes, "german"));

    // The exact lookup does not fall back to another language
    EXPECT(resources.lookup(rcdata, id100, fr) == NULL);

    // Names compare case-insensitively, integer IDs never match names
    data = resources.lookup(rcdata, Res::Id::fromAscii("mydata"), Res::Id::fromId(0));
    EXPECT(data != NULL && bytesEqual(data->bytes, "named"));
    EXPECT(resources.lookup(rcdata, named, en) == NULL);
    EXPECT(resources.lookup(rcdata, Res::Id::fromId(0), Res::Id::fromId(0)) == NULL);

    // Language preference: exact, then neutral, then the first language
    data = resources.lookupLanguage(rcdata, id100, 0x409);
    EXPECT(data != NULL && bytesEqual(data->bytes, "english"));
    data = resources.lookupLanguage(rcdata, id100, 0x40C);
    EXPECT(data != NULL && bytesEqual(data->bytes, "german"));
    data = resources.lookupLanguage(rcdata, named, 0x409);
    EXPECT(data != NULL && bytesEqual(data->bytes, "named"));
    EXPECT(resources.lookupLanguage(rcdata, Res::Id::fromId(999), 0x409) == NULL);

    // Enumeration reaches every leaf
    uint leaves = 0;
    const cList<Res::TypeNode>& types = resources.getTypes();
    cList<Res::TypeNode>::iterator t = types.begin();
    for (; t != types.end(); ++t)
    {
        cList<Res::NameNode>::iterator n = (*t).names.begin();
        for (; n != (*t).names.end(); ++n)
            leaves += (*n).languages.length();
    }
    EXPECT(leaves == 16);
}

/*
 * Returns true if the UTF-16 string equals the ASCII text.
 */
static bool wideIs(const cArray<uint16>& s, const char* text)
{
    uint length = (uint)strlen(text);
    if (s.getSize() != length)
        return false;
    for (uint i = 0; i < length; i++)
        if (s[i] != (uint16)(uint8)text[i])
            return false;
    return true;
}

/*
 * Returns the n-th element of a list.
 */
template <class T>
static const T& nth(const cList<T>& list, uint index)
{
    typename cList<T>::iterator i = list.begin();
    for (uint k = 0; k < index; k++)
        ++i;
    return *i;
}

/*
 * Returns the child of a version node with the given ASCII key, or NULL.
 */
static const cResVersionNode* childNamed(const cResVersionNode& node,
                                         const char* key)
{
    cList<cResVersionNode>::iterator i = node.children.begin();
    for (; i != node.children.end(); ++i)
        if (wideIs((*i).key, key))
            return &(*i);
    return NULL;
}

/*
 * Returns the data of a resource leaf, or NULL.
 */
static const cNtDirResource::Data* leafData(const cNtDirResource& res,
                                            uint type, uint name, uint lang)
{
    return res.lookup(cNtDirResource::Id::fromId((uint16)type),
                      cNtDirResource::Id::fromId((uint16)name),
                      cNtDirResource::Id::fromId((uint16)lang));
}

/*
 * Parses every resource format on the fixture and checks the decoded values.
 */
static void testFormats(const cNtHeader& nt)
{
    Res res;
    res.readDirectory(nt);
    const cNtDirResource::Data* d;

    // RT_MENU: a MENU template with a popup, a separator and a nested popup
    d = leafData(res, Res::RESTYPE_MENU, 1, 0x409);
    EXPECT(d != NULL);
    cResMenu menu;
    if (d != NULL)
        cResourceParser::parseMenu(d->bytes.getBuffer(), d->bytes.getSize(), menu);
    EXPECT(!menu.extended);
    EXPECT(menu.items.length() == 2);
    if (menu.items.length() == 2)
    {
        const cResMenuItem& file = nth(menu.items, 0);
        EXPECT(file.popup && wideIs(file.text, "&File"));
        EXPECT(file.children.length() == 3);
        if (file.children.length() == 3)
        {
            EXPECT(!nth(file.children, 0).popup && nth(file.children, 0).id == 100);
            EXPECT(wideIs(nth(file.children, 0).text, "&Open"));
            // A separator: no ID and no text (llvm-rc writes it as a plain item)
            EXPECT(!nth(file.children, 1).popup && nth(file.children, 1).id == 0);
            EXPECT(nth(file.children, 1).text.getSize() == 0);
            const cResMenuItem& recent = nth(file.children, 2);
            EXPECT(recent.popup && wideIs(recent.text, "Recent"));
            EXPECT(recent.children.length() == 1 && nth(recent.children, 0).id == 201);
        }
        const cResMenuItem& exit = nth(menu.items, 1);
        EXPECT(!exit.popup && exit.id == 101 && wideIs(exit.text, "E&xit"));
    }

    // RT_MENU with MENUEX: the popup carries its own ID
    d = leafData(res, Res::RESTYPE_MENU, 2, 0x409);
    cResMenu menuEx;
    if (d != NULL)
        cResourceParser::parseMenu(d->bytes.getBuffer(), d->bytes.getSize(), menuEx);
    EXPECT(menuEx.extended);
    EXPECT(menuEx.items.length() == 2);
    if (menuEx.items.length() == 2)
    {
        const cResMenuItem& edit = nth(menuEx.items, 0);
        EXPECT(edit.popup && edit.id == 1000 && wideIs(edit.text, "&Edit"));
        EXPECT(edit.children.length() == 1 && nth(edit.children, 0).id == 300);
        EXPECT(wideIs(nth(menuEx.items, 1).text, "Last") && nth(menuEx.items, 1).id == 301);
    }

    // RT_DIALOG: DIALOG with a font and three controls
    d = leafData(res, Res::RESTYPE_DIALOG, 1, 0x409);
    cResDialog dialog;
    if (d != NULL)
        cResourceParser::parseDialog(d->bytes.getBuffer(), d->bytes.getSize(), dialog);
    EXPECT(!dialog.extended);
    EXPECT(dialog.itemCount == 3 && dialog.items.length() == 3);
    EXPECT(dialog.x == 10 && dialog.y == 20 && dialog.cx == 200 && dialog.cy == 100);
    EXPECT(wideIs(dialog.title, "Hello"));
    EXPECT(dialog.hasFont && dialog.pointSize == 8 && wideIs(dialog.typeface, "MS Shell"));
    if (dialog.items.length() == 3)
    {
        const cResDialogItem& ok = nth(dialog.items, 0);
        EXPECT(ok.id == 1 && ok.windowClass.kind == cResName::ORDINAL && ok.windowClass.ordinal == 0x80);
        EXPECT(ok.title.kind == cResName::STRING && wideIs(ok.title.text, "OK"));
        const cResDialogItem& label = nth(dialog.items, 1);
        EXPECT(label.id == 2 && label.windowClass.ordinal == 0x82);
        EXPECT(wideIs(label.title.text, "Name"));
        const cResDialogItem& edit = nth(dialog.items, 2);
        EXPECT(edit.id == 3 && edit.windowClass.kind == cResName::STRING);
        EXPECT(wideIs(edit.windowClass.text, "Edit") && edit.title.kind == cResName::NONE);
        EXPECT(edit.creationData.getSize() == 0 && edit.exStyle == 0x200);
    }

    // RT_DIALOG with DIALOGEX: the font has a weight and the item a help ID
    d = leafData(res, Res::RESTYPE_DIALOG, 2, 0x409);
    cResDialog dialogEx;
    if (d != NULL)
        cResourceParser::parseDialog(d->bytes.getBuffer(), d->bytes.getSize(), dialogEx);
    EXPECT(dialogEx.extended && dialogEx.helpId == 0);
    EXPECT(dialogEx.hasFont && dialogEx.pointSize == 9 && dialogEx.weight == 700);
    EXPECT(dialogEx.charset == 1 && dialogEx.italic == 0);
    EXPECT(wideIs(dialogEx.typeface, "Arial") && wideIs(dialogEx.title, "Ex"));
    EXPECT(dialogEx.items.length() == 1);
    if (dialogEx.items.length() == 1)
    {
        const cResDialogItem& go = nth(dialogEx.items, 0);
        EXPECT(go.helpId == 0x1234 && go.id == 10 && wideIs(go.title.text, "Go"));
        EXPECT((go.style & 0x10000) != 0 && (go.style & 0x1) != 0);  // BS_DEFPUSHBUTTON
        EXPECT(go.windowClass.ordinal == 0x80);
    }

    // RT_ACCELERATOR: three entries, the last one has FLAST
    d = leafData(res, Res::RESTYPE_ACCELERATOR, 1, 0x409);
    cList<cResAccelerator> accel;
    if (d != NULL)
        cResourceParser::parseAccelerators(d->bytes.getBuffer(), d->bytes.getSize(), accel);
    EXPECT(accel.length() == 3);
    if (accel.length() == 3)
    {
        EXPECT(nth(accel, 0).command == 100 && nth(accel, 1).command == 101);
        EXPECT((nth(accel, 1).flags & 0x10) != 0 && nth(accel, 1).key == 'A');   // FALT
        EXPECT((nth(accel, 2).flags & 0x01) != 0 && nth(accel, 2).key == 112);   // FVIRTKEY
        EXPECT((nth(accel, 2).flags & 0x80) != 0 && (nth(accel, 0).flags & 0x80) == 0);
    }

    // RT_STRING: block 1 holds IDs 0..15, block 2 holds IDs 16..31
    d = leafData(res, Res::RESTYPE_STRING, 1, 0x409);
    cList<cResString> strings;
    if (d != NULL)
        cResourceParser::parseStringTable(d->bytes.getBuffer(), d->bytes.getSize(), 1, strings);
    EXPECT(strings.length() == 16);
    if (strings.length() == 16)
    {
        EXPECT(wideIs(nth(strings, 1).text, "one") && nth(strings, 1).id == 1);
        EXPECT(wideIs(nth(strings, 2).text, "two"));
        EXPECT(nth(strings, 0).text.getSize() == 0);
    }
    d = leafData(res, Res::RESTYPE_STRING, 2, 0x409);
    if (d != NULL)
        cResourceParser::parseStringTable(d->bytes.getBuffer(), d->bytes.getSize(), 2, strings);
    EXPECT(strings.length() == 16);
    if (strings.length() == 16)
    {
        EXPECT(wideIs(nth(strings, 1).text, "seventeen") && nth(strings, 1).id == 17);
    }

    // RT_GROUP_ICON -> RT_ICON: a 16x16 32 bpp icon with an AND mask
    d = leafData(res, Res::RESTYPE_GROUP_ICON, 1, 0x409);
    cResGroup icons;
    if (d != NULL)
        cResourceParser::parseGroup(d->bytes.getBuffer(), d->bytes.getSize(), false, icons);
    EXPECT(!icons.cursor && icons.entries.length() == 1);
    if (icons.entries.length() == 1)
    {
        const cResGroupEntry& e = nth(icons.entries, 0);
        EXPECT(e.width == 16 && e.height == 16 && e.bitCount == 32);
        d = leafData(res, Res::RESTYPE_ICON, e.id, 0x409);
        cResImage icon;
        if (d != NULL)
            cResourceParser::parseIcon(d->bytes.getBuffer(), d->bytes.getSize(), icon);
        EXPECT(d != NULL && !icon.isPng && !icon.cursor);
        EXPECT(icon.dib.width == 16 && icon.dib.height == 32 && icon.dib.bitCount == 32);
        EXPECT(icon.dib.bitsSize == 16 * 16 * 4 && icon.dib.maskSize == 64);
    }

    // RT_GROUP_CURSOR -> RT_CURSOR: the hotspot is in the cursor resource
    d = leafData(res, Res::RESTYPE_GROUP_CURSOR, 2, 0x409);
    cResGroup cursors;
    if (d != NULL)
        cResourceParser::parseGroup(d->bytes.getBuffer(), d->bytes.getSize(), true, cursors);
    EXPECT(cursors.cursor && cursors.entries.length() == 1);
    if (cursors.entries.length() == 1)
    {
        const cResGroupEntry& e = nth(cursors.entries, 0);
        d = leafData(res, Res::RESTYPE_CURSOR, e.id, 0x409);
        cResImage cursor;
        if (d != NULL)
            cResourceParser::parseCursor(d->bytes.getBuffer(), d->bytes.getSize(), cursor);
        EXPECT(cursor.cursor && cursor.hotspotX == 3 && cursor.hotspotY == 5);
        EXPECT(cursor.dib.width == 16 && cursor.dib.bitCount == 1);
    }

    // RT_BITMAP: a DIB with a palette and no file header
    d = leafData(res, Res::RESTYPE_BITMAP, 3, 0x409);
    cResDib bitmap;
    if (d != NULL)
        cResourceParser::parseBitmap(d->bytes.getBuffer(), d->bytes.getSize(), bitmap);
    EXPECT(bitmap.width == 4 && bitmap.height == 2 && bitmap.bitCount == 8);
    EXPECT(bitmap.paletteEntries == 2 && bitmap.paletteEntrySize == 4);
    EXPECT(bitmap.bitsSize == 8 && bitmap.maskSize == 0);

    // RT_VERSION: the fixed info, and the StringFileInfo / VarFileInfo tree
    d = leafData(res, Res::RESTYPE_VERSION, 1, 0x409);
    cResVersion version;
    if (d != NULL)
        cResourceParser::parseVersion(d->bytes.getBuffer(), d->bytes.getSize(), version);
    EXPECT(version.hasFixed);
    EXPECT(version.fixed.fileVersionMS == 0x00010002 && version.fixed.fileVersionLS == 0x00030004);
    EXPECT(version.fixed.fileOS == 0x40004 && version.fixed.fileType == 1);
    EXPECT(version.root.children.length() == 2);
    const cResVersionNode* strings_ = childNamed(version.root, "StringFileInfo");
    EXPECT(strings_ != NULL);
    if (strings_ != NULL)
    {
        const cResVersionNode* table = childNamed(*strings_, "040904B0");
        EXPECT(table != NULL);
        const cResVersionNode* company = table ? childNamed(*table, "CompanyName") : NULL;
        EXPECT(company != NULL && company->isText && wideIs(company->text, "Acme"));
    }
    const cResVersionNode* var = childNamed(version.root, "VarFileInfo");
    const cResVersionNode* translation = var ? childNamed(*var, "Translation") : NULL;
    EXPECT(translation != NULL && !translation->isText && translation->binary.getSize() == 4);
    EXPECT(translation != NULL && translation->binary[0] == 0x09 && translation->binary[1] == 0x04);
}

/*
 * Parses 'data' with the parser of the resource 'kind' and returns true if the
 * parser throws. The kinds are the ones used by testFormatsTruncated.
 */
enum {
    KIND_MENU, KIND_DIALOG, KIND_ACCEL, KIND_STRING, KIND_GROUP_ICON,
    KIND_GROUP_CURSOR, KIND_ICON, KIND_CURSOR, KIND_BITMAP, KIND_VERSION
};

static bool parseThrows(uint kind, const uint8* data, uint size)
{
    try
    {
        switch (kind)
        {
        case KIND_MENU: {
            cResMenu m; cResourceParser::parseMenu(data, size, m); break; }
        case KIND_DIALOG: {
            cResDialog d; cResourceParser::parseDialog(data, size, d); break; }
        case KIND_ACCEL: {
            cList<cResAccelerator> a; cResourceParser::parseAccelerators(data, size, a); break; }
        case KIND_STRING: {
            cList<cResString> s; cResourceParser::parseStringTable(data, size, 1, s); break; }
        case KIND_GROUP_ICON: {
            cResGroup g; cResourceParser::parseGroup(data, size, false, g); break; }
        case KIND_GROUP_CURSOR: {
            cResGroup g; cResourceParser::parseGroup(data, size, true, g); break; }
        case KIND_ICON: {
            cResImage i; cResourceParser::parseIcon(data, size, i); break; }
        case KIND_CURSOR: {
            cResImage c; cResourceParser::parseCursor(data, size, c); break; }
        case KIND_BITMAP: {
            cResDib b; cResourceParser::parseBitmap(data, size, b); break; }
        default: {
            cResVersion v; cResourceParser::parseVersion(data, size, v); break; }
        }
    }
    catch (...)
    {
        return true;
    }
    return false;
}

/*
 * Every prefix of every resource is parsed from an exactly sized heap copy, so
 * a read past the end shows up under AddressSanitizer. A prefix must either
 * parse or throw; the full data must parse.
 */
static void testFormatsTruncated(const cNtHeader& nt)
{
    Res res;
    res.readDirectory(nt);
    struct Case { uint type; uint name; uint kind; };
    const Case cases[] = {
        { Res::RESTYPE_MENU, 1, KIND_MENU }, { Res::RESTYPE_MENU, 2, KIND_MENU },
        { Res::RESTYPE_DIALOG, 1, KIND_DIALOG }, { Res::RESTYPE_DIALOG, 2, KIND_DIALOG },
        { Res::RESTYPE_ACCELERATOR, 1, KIND_ACCEL }, { Res::RESTYPE_STRING, 1, KIND_STRING },
        { Res::RESTYPE_GROUP_ICON, 1, KIND_GROUP_ICON },
        { Res::RESTYPE_GROUP_CURSOR, 2, KIND_GROUP_CURSOR },
        { Res::RESTYPE_ICON, 1, KIND_ICON }, { Res::RESTYPE_CURSOR, 2, KIND_CURSOR },
        { Res::RESTYPE_BITMAP, 3, KIND_BITMAP }, { Res::RESTYPE_VERSION, 1, KIND_VERSION }
    };
    for (uint c = 0; c < sizeof(cases) / sizeof(cases[0]); c++)
    {
        const cNtDirResource::Data* d = leafData(res, cases[c].type, cases[c].name, 0x409);
        EXPECT(d != NULL);
        if (d == NULL)
            continue;
        EXPECT(!parseThrows(cases[c].kind, d->bytes.getBuffer(), d->bytes.getSize()));
        for (uint len = 0; len < d->bytes.getSize(); len++)
        {
            uint8* exact = (uint8*)malloc(len ? len : 1);
            for (uint i = 0; i < len; i++)
                exact[i] = d->bytes[i];
            parseThrows(cases[c].kind, exact, len);
            free(exact);
        }
    }
}

/*
 * Crafted malformed resources: each must throw.
 */
static void testFormatsMalformed()
{
    cArray<uint8> b;

    // Accelerator table without FLAST: the table runs past its end
    b.changeSize(8, (uint8)0);
    EXPECT(parseThrows(KIND_ACCEL, b.getBuffer(), 8));

    // Group directory: reserved field not 0, or the wrong type for the kind
    b.changeSize(6 + 14, (uint8)0);
    b[2] = 1;                                       // type icon, one entry
    b[4] = 1;
    b[0] = 1;                                       // reserved is not 0
    EXPECT(parseThrows(KIND_GROUP_ICON, b.getBuffer(), 20));
    b[0] = 0;
    b[2] = 2;                                       // icon directory as cursor
    b[2] = 1;
    EXPECT(parseThrows(KIND_GROUP_CURSOR, b.getBuffer(), 20));

    // String block 0 is not a block
    b.changeSize(32, (uint8)0);
    {
        cList<cResString> s;
        bool thrown = false;
        try { cResourceParser::parseStringTable(b.getBuffer(), 32, 0, s); }
        catch (...) { thrown = true; }
        EXPECT(thrown);
    }

    // Menu header version other than 0 or 1
    b.changeSize(8, (uint8)0);
    b[0] = 7; b[1] = 0; b[2] = 0; b[3] = 0;
    EXPECT(parseThrows(KIND_MENU, b.getBuffer(), 8));

    // Dialog claiming 0xFFFF controls in a buffer that holds none
    b.changeSize(18, (uint8)0);
    b[8] = 0xFF; b[9] = 0xFF;
    EXPECT(parseThrows(KIND_DIALOG, b.getBuffer(), 18));

    // A version node longer than its buffer
    b.changeSize(32, (uint8)0);
    b[0] = 0x00; b[1] = 0x01;                      // wLength = 256
    EXPECT(parseThrows(KIND_VERSION, b.getBuffer(), 32));

    // A bitmap with a huge width: the pixels do not fit
    b.changeSize(48, (uint8)0);
    b[0] = 40;                                       // biSize
    b[4] = 0xFF; b[5] = 0xFF; b[6] = 0xFF; b[7] = 0x7F; // biWidth
    b[8] = 2;                                        // biHeight
    b[12] = 1;                                       // biPlanes
    b[14] = 24;                                      // biBitCount
    EXPECT(parseThrows(KIND_BITMAP, b.getBuffer(), 48));

    // A DIB header size that is neither 12 nor an info header
    b[0] = 13;
    EXPECT(parseThrows(KIND_BITMAP, b.getBuffer(), 48));

    // A cursor with the hotspot only
    EXPECT(parseThrows(KIND_CURSOR, b.getBuffer(), 2));
}

/*
 * The import, delay-load, TLS and export directories of the fixture.
 */
static void testDirectories(const cNtHeader& nt, bool is64)
{
    // Regular import: kernel32!ExitProcess, by name
    cNtDirImport imports(nt);
    EXPECT(imports.getModules().length() == 1);
    if (imports.getModules().length() == 1)
    {
        const cNtDirImport::Module& module = nth(imports.getModules(), 0);
        EXPECT(module.name == cString("kernel32.dll"));
        EXPECT(module.entries.length() == 1);
        if (module.entries.length() == 1)
        {
            const cNtDirImport::Entry& entry = nth(module.entries, 0);
            EXPECT(!entry.byOrdinal && entry.name == cString("ExitProcess"));
            EXPECT(entry.iatRva != 0);
        }
    }

    // Delay-load import: user32!MessageBoxA, RVA based (version 2)
    cNtDirDelayImport delays(nt);
    EXPECT(delays.getModules().length() == 1);
    if (delays.getModules().length() == 1)
    {
        const cNtDirDelayImport::Module& module = nth(delays.getModules(), 0);
        EXPECT(module.name == cString("user32.dll"));
        EXPECT((module.attributes & 1) != 0);
        EXPECT(module.importAddressTableRva != 0 && module.importNameTableRva != 0);
        EXPECT(module.entries.length() == 1);
        if (module.entries.length() == 1)
        {
            const cNtDirImport::Entry& entry = nth(module.entries, 0);
            EXPECT(!entry.byOrdinal && entry.name == cString("MessageBoxA"));
        }
    }

    // TLS: the variable index, the template and one callback
    cNtDirTls tls(nt);
    EXPECT(tls.isPresent());
    EXPECT(tls.is64bit() == is64);
    EXPECT(tls.getAddressOfIndex() != 0);
    EXPECT(tls.getEndAddressOfRawData() >= tls.getStartAddressOfRawData());
    EXPECT(tls.getCallbacks().getSize() == 1);
    if (tls.getCallbacks().getSize() == 1)
    {
        uint64 base = nt.getImageBase();
        EXPECT(tls.getCallbacks()[0] > base);
        EXPECT(tls.getAddressOfCallBacks() != 0 && tls.getAddressOfCallBacks() >= base);
    }

    // Exports: Fwd is a forwarder, its address lies inside the export directory
    cNtDirExport exports;
    EXPECT(nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size != 0);
    exports.readDirectory(nt);
    bool found = false;
    const cNtDirExport::ExportTable& table = exports.getExportArray();
    for (uint i = 0; i < table.getSize(); i++)
    {
        if (table[i].m_isName && table[i].m_name == cString("Fwd"))
        {
            found = true;
            EXPECT(table[i].m_isForwarder);
            EXPECT(table[i].m_forwarder == cString("kernel32.HeapAlloc"));
        }
    }
    EXPECT(found);
}

/*
 * Returns the file offset of a RVA of a PE file on disk, or 0.
 */
static uint fileOffsetOfRva(const cNtHeader& nt, uint rva)
{
    cList<cSectionPtr> sections;
    nt.getSections(sections);
    cList<cSectionPtr>::iterator i = sections.begin();
    for (; i != sections.end(); ++i)
    {
        cNtSectionHeader* s = (cNtSectionHeader*)((*i).getPointer());
        if (rva >= s->VirtualAddress && rva < s->VirtualAddress + s->SizeOfRawData)
            return s->PointerToRawData + (rva - s->VirtualAddress);
    }
    return 0;
}

/*
 * Returns true if reading the delay-load (which == 1) or TLS (which == 2)
 * directory of the file throws.
 */
static bool directoryRejected(const char* path, uint which)
{
    cFileStream stream(path);
    cDosHeader dos(stream, false);
    stream.seek(dos.e_lfanew, basicInput::IO_SEEK_SET);
    cNtHeader nt(stream);
    try
    {
        if (which == 1)
        {
            cNtDirDelayImport delays(nt);
        } else
        {
            cNtDirTls tls(nt);
        }
    }
    catch (...)
    {
        return true;
    }
    return false;
}

/*
 * Malformed delay-load and TLS directories: the file is patched on disk and
 * the parser must throw.
 */
static void testDirectoriesMalformed(const cNtHeader& nt, const char* workdir,
                                     const cArray<uint8>& original)
{
    char path[512];

    // A delay-load descriptor whose DLL name RVA is outside the image
    uint delayOff = fileOffsetOfRva(nt,
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress);
    EXPECT(delayOff != 0);
    snprintf(path, sizeof(path), "%s/delay.exe", workdir);
    cArray<uint8> bytes(original);
    putUint32(bytes, delayOff + 4, 0x7FFFFF00UL);   // DllNameRVA
    EXPECT(writeFile(path, bytes));
    EXPECT(directoryRejected(path, 1));

    // A TLS callback table outside the image
    uint tlsOff = fileOffsetOfRva(nt,
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
    EXPECT(tlsOff != 0);
    snprintf(path, sizeof(path), "%s/tls.exe", workdir);
    bytes = original;
    if (nt.is64bit())
    {
        putUint32(bytes, tlsOff + 24, 0x7FFFFF00UL);   // AddressOfCallBacks
        putUint32(bytes, tlsOff + 28, 0);
    } else
    {
        putUint32(bytes, tlsOff + 12, 0x7FFFFF00UL);
    }
    EXPECT(writeFile(path, bytes));
    EXPECT(directoryRejected(path, 2));
}

/*
 * Reads the export directory of a file on disk into 'table'. Returns false when
 * the parser throws.
 */
static bool exportsRead(const char* path, cNtDirExport::ExportTable& table)
{
    cFileStream stream(path);
    cDosHeader dos(stream, false);
    stream.seek(dos.e_lfanew, basicInput::IO_SEEK_SET);
    cNtHeader nt(stream);
    try
    {
        cNtDirExport exports;
        exports.readDirectory(nt);
        table = exports.getExportArray();
    }
    catch (...)
    {
        return false;
    }
    return true;
}

/*
 * Export tables that the loader must accept: a module with NumberOfNames 0
 * (exports by ordinal only, as the MFC DLLs), whose name tables point outside
 * the export directory, and a name whose ordinal index is out of range.
 * Ordinals are OrdinalBase + index into the address table, for every export.
 */
static void testExportOrdinals(const cNtHeader& nt, const char* workdir,
                               const cArray<uint8>& original)
{
    cNtDirExport exports;
    exports.readDirectory(nt);
    cNtDirExport::ExportTable orig = exports.getExportArray();

    const uint dirRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    const uint dirSize = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    const uint dirOff = fileOffsetOfRva(nt, dirRva);
    EXPECT(dirOff != 0);
    if (dirOff == 0)
        return;

    // IMAGE_EXPORT_DIRECTORY: Base at +16, NumberOfFunctions +20, NumberOfNames +24,
    // AddressOfNames +32, AddressOfNameOrdinals +36
    const uint base = getUint32(original, dirOff + 16);
    const uint functions = getUint32(original, dirOff + 20);
    const uint names = getUint32(original, dirOff + 24);
    const uint ordinalsRva = getUint32(original, dirOff + 36);
    // readDirectory appends the entry point after the address table
    const uint extra = nt.OptionalHeader.AddressOfEntryPoint ? 1 : 0;
    EXPECT(orig.getSize() == functions + extra);
    EXPECT(names != 0 && functions != 0);

    uint namedOriginal = 0;
    for (uint i = 0; i < functions; i++)
    {
        EXPECT((uint)orig[i].m_ordinal == base + i);
        if (orig[i].m_isName)
            namedOriginal++;
    }
    EXPECT(namedOriginal == names);

    char path[512];
    cArray<uint8> bytes(original);
    cNtDirExport::ExportTable table;

    // Ordinal-only, name tables outside the image (the mfc30.dll layout).
    snprintf(path, sizeof(path), "%s/ordonly.exe", workdir);
    bytes = original;
    putUint32(bytes, dirOff + 24, 0);
    putUint32(bytes, dirOff + 32, 0x7FFFFF00UL);
    putUint32(bytes, dirOff + 36, 0x7FFFFF00UL);
    EXPECT(writeFile(path, bytes));
    EXPECT(exportsRead(path, table));
    EXPECT(table.getSize() == functions + extra);
    bool anyNamed = false, ordinalsOk = true, forwarder = false;
    for (uint i = 0; i < functions; i++)
    {
        if (table[i].m_isName)
            anyNamed = true;
        if ((uint)table[i].m_ordinal != base + i)
            ordinalsOk = false;
        if (table[i].m_isForwarder && table[i].m_forwarder == cString("kernel32.HeapAlloc"))
            forwarder = true;
    }
    EXPECT(!anyNamed);
    EXPECT(ordinalsOk);
    EXPECT(forwarder);

    // Ordinal-only, the name ordinal table starts inside the directory and runs
    // past its end (the mfco30.dll layout): it must not be read at all.
    snprintf(path, sizeof(path), "%s/ordinside.exe", workdir);
    bytes = original;
    putUint32(bytes, dirOff + 24, 0);
    putUint32(bytes, dirOff + 36, dirRva + dirSize - 2);
    EXPECT(writeFile(path, bytes));
    EXPECT(exportsRead(path, table));
    EXPECT(table.getSize() == functions + extra);

    // A name whose ordinal index is past the address table is not an export:
    // it is skipped, and the other names are kept.
    snprintf(path, sizeof(path), "%s/ordrange.exe", workdir);
    bytes = original;
    uint nameOrdinals = fileOffsetOfRva(nt, ordinalsRva);
    EXPECT(nameOrdinals != 0);
    bytes[nameOrdinals] = (uint8)functions;
    bytes[nameOrdinals + 1] = (uint8)(functions >> 8);
    EXPECT(writeFile(path, bytes));
    EXPECT(exportsRead(path, table));
    uint namedNow = 0;
    for (uint i = 0; i < functions; i++)
        if (table[i].m_isName)
            namedNow++;
    EXPECT(namedNow == namedOriginal - 1);
}

/*
 * Malformed directories must throw, never read outside the image.
 */
static void testMalformed(cNtHeader& nt, const char* workdir,
                          const cArray<uint8>& original)
{
    IMAGE_DATA_DIRECTORY saved =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];

    // A directory too small for its own header
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 4;
    EXPECT(readRejected(nt));

    // A directory above the size limit
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = saved;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x7FFFFFFF;
    EXPECT(readRejected(nt));

    // A directory outside every section
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = saved;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x7FFFFF00;
    EXPECT(readRejected(nt));
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = saved;

    char path[512];
    cArray<uint8> bytes(original);
    uint rsrc = resourceFileOffset(nt);

    // A name entry that points back to the root directory: the language level
    // then reads type entries and must reject them (no cycles).
    snprintf(path, sizeof(path), "%s/cycle.exe", workdir);
    bytes = original;
    uint typeDir = subdirOfId(bytes, rsrc, Res::RESTYPE_RCDATA, rsrc);
    putUint32(bytes, typeDir + 16 + 4, 0x80000000UL);
    EXPECT(writeFile(path, bytes));
    EXPECT(fileRejected(path));

    // A data entry whose size runs past the end of the image section
    snprintf(path, sizeof(path), "%s/dataoob.exe", workdir);
    bytes = original;
    uint nameDir = subdirOfId(bytes, typeDir, 100, rsrc);
    uint leaf = rsrc + getUint32(bytes, nameDir + 16 + 4);
    putUint32(bytes, leaf + 4, 0x00FFFFFF);
    EXPECT(writeFile(path, bytes));
    EXPECT(fileRejected(path));

    // A truncated file: the resource section cannot be read completely
    snprintf(path, sizeof(path), "%s/truncated.exe", workdir);
    bytes = original;
    bytes.changeSize(rsrc + 8);
    EXPECT(writeFile(path, bytes));
    EXPECT(truncatedRejected(path));
}

/*
 * Regressions found in review: BI_BITFIELDS masks, trailing version padding.
 */
static void testFormatsReview()
{
    // 16 bit BI_BITFIELDS DIB: the three masks sit before the pixels
    cArray<uint8> b;
    b.changeSize(40 + 12 + 4, (uint8)0);
    b[0] = 40;
    b[4] = 2;                       // biWidth
    b[8] = 1;                       // biHeight
    b[12] = 1;                      // biPlanes
    b[14] = 16;                     // biBitCount
    b[16] = 3;                      // BI_BITFIELDS
    cResDib dib;
    cResourceParser::parseBitmap(b.getBuffer(), b.getSize(), dib);
    EXPECT(dib.paletteEntries == 0);
    EXPECT(dib.bitsOffset == 52);
    EXPECT(dib.bitsSize == 4);

    // A version root followed by one child and four bytes of trailing padding
    const char* rootName = "VS_VERSION_INFO";
    cArray<uint8> v;
    v.changeSize(56, (uint8)0);
    v[0] = 56;                      // wLength
    v[4] = 1;                       // wType: text
    for (uint i = 0; i < 15; i++)
        v[6 + 2 * i] = (uint8)rootName[i];
    v[40] = 10;                     // child wLength
    v[44] = 1;                      // child wType
    v[46] = 'A';
    cResVersion version;
    bool thrown = false;
    try { cResourceParser::parseVersion(v.getBuffer(), v.getSize(), version); }
    catch (...) { thrown = true; }
    EXPECT(!thrown);
    EXPECT(version.root.children.length() == 1);
}

/*
 * A version 1 (virtual address based) delay-load descriptor: the descriptor
 * fields and the ILT entries are virtual addresses.
 */
static void testDelayV1(const cNtHeader& nt, const char* workdir,
                        const cArray<uint8>& original)
{
    if (nt.is64bit())
        return;
    uint32 base = (uint32)nt.getImageBase();
    uint delayOff = fileOffsetOfRva(nt,
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress);
    EXPECT(delayOff != 0);
    cArray<uint8> bytes(original);
    uint32 intRva = getUint32(bytes, delayOff + 16);
    uint intOff = fileOffsetOfRva(nt, intRva);
    putUint32(bytes, delayOff + 0, 0);
    for (uint field = 4; field <= 16; field += 4)
        putUint32(bytes, delayOff + field, getUint32(bytes, delayOff + field) + base);
    putUint32(bytes, intOff, getUint32(bytes, intOff) + base);
    char path[512];
    snprintf(path, sizeof(path), "%s/delayv1.exe", workdir);
    EXPECT(writeFile(path, bytes));

    cFileStream stream(path);
    cDosHeader dos(stream, false);
    stream.seek(dos.e_lfanew, basicInput::IO_SEEK_SET);
    cNtHeader patched(stream);
    cNtDirDelayImport delays(patched);
    EXPECT(delays.getModules().length() == 1);
    if (delays.getModules().length() == 1)
    {
        const cNtDirDelayImport::Module& module = nth(delays.getModules(), 0);
        EXPECT(module.name == cString("user32.dll"));
        EXPECT(module.importNameTableRva == intRva);
        EXPECT(module.entries.length() == 1);
        if (module.entries.length() == 1)
            EXPECT(nth(module.entries, 0).name == cString("MessageBoxA"));
    }

    // A data entry with a 4 GB size must be rejected before any allocation
    cNtHeader& nt2 = patched;
    uint rsrc = resourceFileOffset(nt2);
    uint typeDir = subdirOfId(original, rsrc, Res::RESTYPE_RCDATA, rsrc);
    uint nameDir = subdirOfId(original, typeDir, 100, rsrc);
    uint leaf = rsrc + getUint32(original, nameDir + 16 + 4);
    bytes = original;
    putUint32(bytes, leaf + 4, 0xFFFFFFFFUL);
    snprintf(path, sizeof(path), "%s/data4g.exe", workdir);
    EXPECT(writeFile(path, bytes));
    EXPECT(fileRejected(path));
}

int main(int argc, const char** argv)
{
    if (argc != 3)
    {
        cout << "Usage: peTests <fixture.exe> <workdir>" << endl;
        return 2;
    }

    cArray<uint8> original;
    if (!readFile(argv[1], original))
    {
        cout << "cannot read " << argv[1] << endl;
        return 2;
    }

    try
    {
        cFileStream stream(argv[1]);
        cDosHeader dos(stream, false);
        stream.seek(dos.e_lfanew, basicInput::IO_SEEK_SET);
        cNtHeader nt(stream);

        testLookup(nt);
        testFormats(nt);
        testFormatsTruncated(nt);
        testFormatsMalformed();
        testDirectories(nt, nt.is64bit());
        testDirectoriesMalformed(nt, argv[2], original);
        testExportOrdinals(nt, argv[2], original);
        testMalformed(nt, argv[2], original);
        testFormatsReview();
        testDelayV1(nt, argv[2], original);
    }
    catch (cException& e)
    {
        cout << "FAIL unexpected exception" << endl;
        e.print();
        g_failures++;
    }
    catch (...)
    {
        cout << "FAIL unexpected exception" << endl;
        g_failures++;
    }

    if (g_failures == 0)
        cout << "peTests: OK" << endl;
    else
        cout << "peTests: " << g_failures << " FAILED" << endl;
    return g_failures == 0 ? 0 : 1;
}

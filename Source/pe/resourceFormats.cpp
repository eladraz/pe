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
 * resourceFormats.cpp
 *
 * Implementation file
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/data/list.h"
#include "xStl/except/exception.h"
#include "pe/resourceReader.h"
#include "pe/resourceFormats.h"

// Menu item flags (MENUITEMTEMPLATE)
#define MENU_MF_POPUP      0x0010
#define MENU_MF_END        0x0080
// Menu item flags (MENUEX_TEMPLATE_ITEM bResInfo)
#define MENUEX_MF_POPUP    0x01
#define MENUEX_MF_END      0x80
// Dialog style bit: a font is given in the template
#define DIALOG_DS_SETFONT  0x40
// Upper bound for nested menu and version nodes
#define MAX_NESTING        16
// Upper bound for the palette of a DIB
#define MAX_PALETTE        256
// Accelerator flag: last entry of the table
#define ACCEL_FLAST        0x80
// Bitmap compression values
#define DIB_BI_RLE8        1
#define DIB_BI_RLE4        2
#define DIB_BI_BITFIELDS  3
// VS_FIXEDFILEINFO signature
#ifndef VS_FFI_SIGNATURE
#define VS_FFI_SIGNATURE   0xFEEF04BD
#endif
#define VS_FFI_SIZE        52
// PNG signature (first 8 bytes of a PNG image)
static const uint8 PNG_SIGNATURE[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };

cResName::cResName()
    : kind(NONE), ordinal(0)
{
}

cResMenuItem::cResMenuItem()
    : type(0), state(0), id(0), helpId(0), popup(false)
{
}

cResMenu::cResMenu()
    : extended(false), helpId(0)
{
}

cResDialogItem::cResDialogItem()
    : helpId(0), exStyle(0), style(0), x(0), y(0), cx(0), cy(0), id(0)
{
}

cResDialog::cResDialog()
    : extended(false), helpId(0), exStyle(0), style(0), itemCount(0),
      x(0), y(0), cx(0), cy(0), hasFont(false), pointSize(0), weight(0),
      italic(0), charset(0)
{
}

cResAccelerator::cResAccelerator()
    : flags(0), key(0), command(0)
{
}

cResString::cResString()
    : id(0)
{
}

cResGroupEntry::cResGroupEntry()
    : width(0), height(0), colorCount(0), planes(0), bitCount(0),
      bytesInResource(0), id(0)
{
}

cResGroup::cResGroup()
    : cursor(false)
{
}

cResDib::cResDib()
    : headerSize(0), width(0), height(0), planes(0), bitCount(0),
      compression(0), paletteEntries(0), paletteEntrySize(0),
      paletteOffset(0), bitsOffset(0), bitsSize(0), maskOffset(0), maskSize(0)
{
}

cResImage::cResImage()
    : cursor(false), hotspotX(0), hotspotY(0), isPng(false),
      pngOffset(0), pngSize(0)
{
}

cResVersionNode::cResVersionNode()
    : isText(false)
{
}

cResFixedFileInfo::cResFixedFileInfo()
    : fileVersionMS(0), fileVersionLS(0), productVersionMS(0),
      productVersionLS(0), fileFlagsMask(0), fileFlags(0), fileOS(0),
      fileType(0), fileSubtype(0), fileDateMS(0), fileDateLS(0)
{
}

cResVersion::cResVersion()
    : hasFixed(false)
{
}

/*
 * Reads the rest of a null-terminated UTF-16 string whose first code unit has
 * already been read. 'first' must not be 0.
 */
static void readWideStringAfter(cResourceReader& reader, uint16 first,
                                cArray<uint16>& out)
{
    cArray<uint16> chars;
    chars.append(first);
    for (;;)
    {
        uint16 ch = reader.readUint16();
        if (ch == 0)
            break;
        chars.append(ch);
    }
    out = chars;
}

/*
 * Reads a dialog or menu name: 0 (none), 0xFFFF followed by an ordinal, or a
 * string.
 */
static void readName(cResourceReader& reader, cResName& name)
{
    uint16 first = reader.readUint16();
    if (first == 0)
    {
        name.kind = cResName::NONE;
        return;
    }
    if (first == 0xFFFF)
    {
        name.kind = cResName::ORDINAL;
        name.ordinal = reader.readUint16();
        return;
    }
    name.kind = cResName::STRING;
    readWideStringAfter(reader, first, name.text);
}

/*
 * Reads the menu items of one level until an item with the end flag. A popup
 * item reads its own submenu first.
 */
static void parseMenuItems(cResourceReader& reader, bool extended, uint depth,
                           cList<cResMenuItem>& items)
{
    CHECK_MSG(depth < MAX_NESTING, "resource: menu nested too deeply");
    for (;;)
    {
        cResMenuItem item;
        bool end;
        if (!extended)
        {
            // MENUITEMTEMPLATE: WORD option, [WORD id if not popup], WCHAR text[]
            uint16 option = reader.readUint16();
            item.type = option;
            item.popup = (option & MENU_MF_POPUP) != 0;
            if (!item.popup)
                item.id = reader.readUint16();
            reader.readWideString(item.text);
            end = (option & MENU_MF_END) != 0;
        } else
        {
            // MENUEX_TEMPLATE_ITEM: DWORD type, state, id; BYTE bResInfo;
            // WCHAR text[] (WORD aligned); DWORD helpId (popups only)
            item.type = reader.readUint32();
            item.state = reader.readUint32();
            item.id = reader.readUint32();
            uint8 info = reader.readUint8();
            item.popup = (info & MENUEX_MF_POPUP) != 0;
            end = (info & MENUEX_MF_END) != 0;
            reader.align2();
            reader.readWideString(item.text);
            reader.align4();
            if (item.popup)
                item.helpId = reader.readUint32();
        }

        if (item.popup)
            parseMenuItems(reader, extended, depth + 1, item.children);
        items.append(item);
        if (end)
            break;
    }
}

void cResourceParser::parseMenu(const uint8* data, uint size, cResMenu& menu)
{
    menu = cResMenu();
    cResourceReader reader(data, size);

    // The header: WORD version, WORD offset of the first item from offset 4.
    // A MENUEX header carries version 1 and a DWORD help ID after the offset.
    uint16 version = reader.readUint16();
    uint16 offset  = reader.readUint16();
    CHECK_MSG(version == 0 || version == 1, "resource: unknown menu version");
    if (version == 1)
    {
        menu.extended = true;
        if (offset >= 4)
        {
            reader.seek(4);
            menu.helpId = reader.readUint32();
        }
    }
    reader.seek(4 + offset);
    parseMenuItems(reader, menu.extended, 0, menu.items);
}

void cResourceParser::parseDialog(const uint8* data, uint size,
                                  cResDialog& dialog)
{
    dialog = cResDialog();
    cResourceReader reader(data, size);

    // DLGTEMPLATEEX starts with WORD 1 and WORD 0xFFFF
    uint16 first  = reader.readUint16();
    uint16 second = reader.readUint16();
    if ((first == 1) && (second == 0xFFFF))
    {
        dialog.extended = true;
        dialog.helpId   = reader.readUint32();
        dialog.exStyle  = reader.readUint32();
        dialog.style    = reader.readUint32();
    } else
    {
        reader.seek(0);
        dialog.style   = reader.readUint32();
        dialog.exStyle = reader.readUint32();
    }
    dialog.itemCount = reader.readUint16();
    dialog.x  = (int16)reader.readUint16();
    dialog.y  = (int16)reader.readUint16();
    dialog.cx = (int16)reader.readUint16();
    dialog.cy = (int16)reader.readUint16();

    readName(reader, dialog.menu);
    readName(reader, dialog.windowClass);
    reader.readWideString(dialog.title);

    dialog.hasFont = (dialog.style & DIALOG_DS_SETFONT) != 0;
    if (dialog.hasFont)
    {
        dialog.pointSize = reader.readUint16();
        if (dialog.extended)
        {
            dialog.weight  = reader.readUint16();
            dialog.italic  = reader.readUint8();
            dialog.charset = reader.readUint8();
        }
        reader.readWideString(dialog.typeface);
    }

    // Each control starts on a DWORD boundary
    for (uint i = 0; i < dialog.itemCount; i++)
    {
        reader.align4();
        cResDialogItem item;
        if (dialog.extended)
        {
            item.helpId  = reader.readUint32();
            item.exStyle = reader.readUint32();
            item.style   = reader.readUint32();
            item.x  = (int16)reader.readUint16();
            item.y  = (int16)reader.readUint16();
            item.cx = (int16)reader.readUint16();
            item.cy = (int16)reader.readUint16();
            item.id = reader.readUint32();
        } else
        {
            item.style   = reader.readUint32();
            item.exStyle = reader.readUint32();
            item.x  = (int16)reader.readUint16();
            item.y  = (int16)reader.readUint16();
            item.cx = (int16)reader.readUint16();
            item.cy = (int16)reader.readUint16();
            item.id = reader.readUint16();
        }
        readName(reader, item.windowClass);
        readName(reader, item.title);

        uint16 creationSize = reader.readUint16();
        item.creationData.changeSize(creationSize);
        reader.readBytes(item.creationData.getBuffer(), creationSize);
        dialog.items.append(item);
    }
}

void cResourceParser::parseAccelerators(const uint8* data, uint size,
                                        cList<cResAccelerator>& table)
{
    table.removeAll();
    cResourceReader reader(data, size);
    for (;;)
    {
        // ACCELTABLEENTRY: WORD flags, key, cmd, padding
        cResAccelerator entry;
        entry.flags   = reader.readUint16();
        entry.key     = reader.readUint16();
        entry.command = reader.readUint16();
        reader.readUint16();
        table.append(entry);
        if (entry.flags & ACCEL_FLAST)
            break;
    }
}

void cResourceParser::parseStringTable(const uint8* data, uint size,
                                       uint16 blockId,
                                       cList<cResString>& strings)
{
    strings.removeAll();
    CHECK_MSG(blockId != 0, "resource: string block id 0");
    cResourceReader reader(data, size);
    for (uint i = 0; i < 16; i++)
    {
        // A string is a WORD length in code units, then the code units
        uint16 length = reader.readUint16();
        cResString str;
        str.id = (uint16)((blockId - 1) * 16 + i);
        reader.readWideChars(str.text, length);
        strings.append(str);
    }
}

void cResourceParser::parseGroup(const uint8* data, uint size, bool cursor,
                                 cResGroup& group)
{
    group = cResGroup();
    group.cursor = cursor;
    cResourceReader reader(data, size);

    uint16 reserved = reader.readUint16();
    uint16 type     = reader.readUint16();
    uint16 count    = reader.readUint16();
    CHECK_MSG(reserved == 0, "resource: group directory reserved field");
    CHECK_MSG(type == (cursor ? 2 : 1), "resource: group directory type");

    for (uint i = 0; i < count; i++)
    {
        cResGroupEntry entry;
        if (cursor)
        {
            // GRPCURSORDIRENTRY: WORD width, height, planes, bitCount;
            // DWORD bytesInRes; WORD id
            entry.width  = reader.readUint16();
            entry.height = reader.readUint16();
            entry.planes = reader.readUint16();
            entry.bitCount = reader.readUint16();
        } else
        {
            // GRPICONDIRENTRY: BYTE width, height, colorCount, reserved;
            // WORD planes, bitCount; DWORD bytesInRes; WORD id
            entry.width      = reader.readUint8();
            entry.height     = reader.readUint8();
            entry.colorCount = reader.readUint8();
            reader.readUint8();
            entry.planes   = reader.readUint16();
            entry.bitCount = reader.readUint16();
        }
        entry.bytesInResource = reader.readUint32();
        entry.id = reader.readUint16();
        group.entries.append(entry);
    }
}

/*
 * Reads a DIB (BITMAPCOREHEADER or BITMAPINFOHEADER and later versions),
 * its palette and its pixel data. For an icon or cursor (hasMask) the stored
 * height is twice the image height and an AND mask follows the pixels.
 */
static void parseDib(cResourceReader& reader, bool hasMask, cResDib& dib)
{
    uint start = reader.tell();
    uint32 headerSize = reader.readUint32();
    uint32 clrUsed = 0;
    if (headerSize == 12)
    {
        // BITMAPCOREHEADER: 16 bit dimensions, 3 byte palette entries
        dib.headerSize = 12;
        dib.width      = reader.readUint16();
        dib.height     = (int16)reader.readUint16();
        dib.planes     = reader.readUint16();
        dib.bitCount   = reader.readUint16();
        dib.compression = 0;
        dib.paletteEntrySize = 3;
    } else
    {
        CHECK_MSG(headerSize >= 40 && headerSize <= 256,
                  "resource: unknown DIB header size");
        dib.headerSize = headerSize;
        dib.width      = reader.readUint32();
        dib.height     = (int32)reader.readUint32();
        dib.planes     = reader.readUint16();
        dib.bitCount   = reader.readUint16();
        dib.compression = reader.readUint32();
        uint32 sizeImage = reader.readUint32();
        reader.readUint32(); // XPelsPerMeter
        reader.readUint32(); // YPelsPerMeter
        clrUsed = reader.readUint32();
        reader.readUint32(); // ClrImportant
        dib.paletteEntrySize = 4;
        // The bit masks of BI_BITFIELDS follow a 40 byte header; later headers
        // hold them inside the header
        // The stored size of the image is used for the compressed formats
        dib.bitsSize = sizeImage;
        reader.seek(start + headerSize);
        // The three masks of BI_BITFIELDS sit between a 40 byte header and the
        // palette or pixels (later headers hold them inside the header)
        if ((dib.compression == DIB_BI_BITFIELDS) && (headerSize == 40))
            reader.skip(12);
    }

    // The palette of the image, if any
    uint32 entries = 0;
    if (dib.bitCount != 0 && dib.bitCount <= 8)
        entries = clrUsed ? clrUsed : (1u << dib.bitCount);
    else
        entries = clrUsed;
    CHECK_MSG(entries <= MAX_PALETTE, "resource: DIB palette too large");
    dib.paletteEntries = entries;
    dib.paletteOffset  = reader.tell();
    reader.skip(entries * dib.paletteEntrySize);

    // The pixel rows are DWORD aligned
    uint64 absHeight = (dib.height < 0) ? (uint64)(-(int64)dib.height)
                                        : (uint64)dib.height;
    if (hasMask)
        absHeight /= 2;
    uint64 rowStride = (((uint64)dib.width * dib.bitCount + 31) / 32) * 4;
    uint64 bitsSize = rowStride * absHeight;
    if ((dib.compression == DIB_BI_RLE8) || (dib.compression == DIB_BI_RLE4))
        bitsSize = dib.bitsSize;
    CHECK_MSG(bitsSize <= reader.size(), "resource: DIB pixels too large");
    dib.bitsOffset = reader.tell();
    dib.bitsSize   = (uint32)bitsSize;
    reader.skip((uint)bitsSize);

    if (hasMask)
    {
        uint64 maskStride = (((uint64)dib.width + 31) / 32) * 4;
        uint64 maskSize = maskStride * absHeight;
        CHECK_MSG(maskSize <= reader.size(), "resource: icon mask too large");
        dib.maskOffset = reader.tell();
        dib.maskSize   = (uint32)maskSize;
        reader.skip((uint)maskSize);
    } else
    {
        dib.maskOffset = 0;
        dib.maskSize   = 0;
    }
}

/*
 * Reads an icon or cursor image: a PNG, or a DIB with an AND mask.
 */
static void parseImage(cResourceReader& reader, bool cursor, cResImage& image)
{
    image.cursor = cursor;
    bool png = (reader.size() - reader.tell() >= 8);
    for (uint i = 0; png && i < 8; i++)
        png = (reader.data()[reader.tell() + i] == PNG_SIGNATURE[i]);
    if (png)
    {
        image.isPng     = true;
        image.pngOffset = reader.tell();
        image.pngSize   = reader.size() - reader.tell();
        return;
    }
    parseDib(reader, true, image.dib);
}

void cResourceParser::parseIcon(const uint8* data, uint size, cResImage& image)
{
    image = cResImage();
    cResourceReader reader(data, size);
    parseImage(reader, false, image);
}

void cResourceParser::parseCursor(const uint8* data, uint size,
                                  cResImage& image)
{
    image = cResImage();
    cResourceReader reader(data, size);
    image.hotspotX = reader.readUint16();
    image.hotspotY = reader.readUint16();
    parseImage(reader, true, image);
}

void cResourceParser::parseBitmap(const uint8* data, uint size, cResDib& dib)
{
    dib = cResDib();
    cResourceReader reader(data, size);
    parseDib(reader, false, dib);
}

/*
 * Reads one VS_VERSIONINFO node that starts at 'start' and ends no later than
 * 'parentEnd'. Returns the length of the node (without its padding).
 */
static uint parseVersionNode(const uint8* data, uint start, uint parentEnd,
                             uint depth, cResVersionNode& node)
{
    CHECK_MSG(depth < MAX_NESTING, "resource: version info nested too deeply");

    cResourceReader header(data, parentEnd);
    header.seek(start);
    uint16 length      = header.readUint16();
    uint16 valueLength = header.readUint16();
    uint16 type        = header.readUint16();
    CHECK_MSG(length >= 6, "resource: version info node too small");
    CHECK_MSG((uint64)start + length <= (uint64)parentEnd,
              "resource: version info node past its parent");

    // Every field of the node must stay inside the node
    uint end = start + length;
    cResourceReader reader(data, end);
    reader.seek(start + 6);
    reader.readWideString(node.key);
    reader.align4();

    node.isText = (type == 1);
    if (node.isText)
    {
        reader.readWideChars(node.text, valueLength);
        // Drop the terminator of a text value
        if ((node.text.getSize() > 0) && (node.text[node.text.getSize() - 1] == 0))
            node.text.changeSize(node.text.getSize() - 1);
    } else
    {
        node.binary.changeSize(valueLength);
        reader.readBytes(node.binary.getBuffer(), valueLength);
    }
    reader.align4();

    // The children follow the value, each one on a DWORD boundary
    // (less than a header left: the padding of the last child)
    while (end - reader.tell() >= 6)
    {
        cResVersionNode child;
        uint childLength = parseVersionNode(data, reader.tell(), end, depth + 1,
                                            child);
        node.children.append(child);
        reader.seek(reader.tell() + childLength);
        reader.align4();
    }
    return length;
}

void cResourceParser::parseVersion(const uint8* data, uint size,
                                   cResVersion& version)
{
    version = cResVersion();
    parseVersionNode(data, 0, size, 0, version.root);

    // The root is "VS_VERSION_INFO" (UTF-16)
    const char* rootName = "VS_VERSION_INFO";
    bool isRoot = (version.root.key.getSize() == 15);
    for (uint i = 0; isRoot && i < 15; i++)
        isRoot = (version.root.key[i] == (uint16)rootName[i]);
    CHECK_MSG(isRoot, "resource: version info root is not VS_VERSION_INFO");

    // VS_FIXEDFILEINFO is the binary value of the root
    const cArray<uint8>& value = version.root.binary;
    if (value.getSize() < VS_FFI_SIZE)
        return;
    cResourceReader fixed(value.getBuffer(), value.getSize());
    if (fixed.readUint32() != VS_FFI_SIGNATURE)
        return;
    fixed.readUint32(); // dwStrucVersion
    version.fixed.fileVersionMS     = fixed.readUint32();
    version.fixed.fileVersionLS     = fixed.readUint32();
    version.fixed.productVersionMS  = fixed.readUint32();
    version.fixed.productVersionLS  = fixed.readUint32();
    version.fixed.fileFlagsMask     = fixed.readUint32();
    version.fixed.fileFlags         = fixed.readUint32();
    version.fixed.fileOS            = fixed.readUint32();
    version.fixed.fileType          = fixed.readUint32();
    version.fixed.fileSubtype       = fixed.readUint32();
    version.fixed.fileDateMS        = fixed.readUint32();
    version.fixed.fileDateLS        = fixed.readUint32();
    version.hasFixed = true;
}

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
 * resourceFormats.h
 *
 * Parsers of the resource formats that live in the data of a resource (the
 * bytes returned by cNtDirResource). They work on a plain byte buffer and do
 * not depend on the PE image: the caller passes the data of one resource leaf.
 *
 * Strings are kept as UTF-16 code units (cArray<uint16>), without the
 * terminator. Conversion to other encodings is left to the string layer.
 *
 * Every read is bounds-checked. A malformed or truncated resource throws
 * cException; the parsers never read outside the buffer.
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#ifndef __TBA_PE_RESOURCE_FORMATS_H
#define __TBA_PE_RESOURCE_FORMATS_H

#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/data/list.h"

/*
 * A name or an ordinal used by a dialog or a menu template: an empty field, a
 * 16 bit ordinal (a 0xFFFF prefix in the file, e.g. the predefined classes
 * 0x80..0x85), or a UTF-16 string.
 */
struct cResName {
    enum Kind {
        NONE,
        ORDINAL,
        STRING
    };

    cResName();

    Kind kind;
    // The ordinal. Valid when kind is ORDINAL
    uint16 ordinal;
    // The UTF-16 code units. Valid when kind is STRING
    cArray<uint16> text;
};

/*
 * One menu item (MENUITEMTEMPLATE or MENUEX_TEMPLATE_ITEM). Popup items hold
 * the items of their submenu in 'children'.
 */
struct cResMenuItem {
    cResMenuItem();

    // MENU: the option flags (MF_*). MENUEX: dwType
    uint32 type;
    // MENUEX: dwState. Always 0 for MENU
    uint32 state;
    // The command ID. Always 0 for popups
    uint32 id;
    // MENUEX popups: dwHelpId. Always 0 otherwise
    uint32 helpId;
    // True for a popup (submenu) item
    bool popup;
    // The UTF-16 text, with '&' mnemonics and '\t' accelerator text
    cArray<uint16> text;
    // The items of the submenu. Only for popups
    cList<cResMenuItem> children;
};

/*
 * A menu resource: RT_MENU (MENU) or RT_MENU with the extended template
 * (MENUEX, first WORD 1 in the header).
 */
struct cResMenu {
    cResMenu();

    // True for a MENUEX template
    bool extended;
    // The menu help ID (MENUEX only)
    uint32 helpId;
    // The top level items
    cList<cResMenuItem> items;
};

/*
 * One control of a dialog (DLGITEMTEMPLATE or DLGITEMTEMPLATEEX).
 */
struct cResDialogItem {
    cResDialogItem();

    // DLGITEMTEMPLATEEX: helpID. Always 0 for DLGITEMTEMPLATE
    uint32 helpId;
    uint32 exStyle;
    uint32 style;
    int16 x;
    int16 y;
    int16 cx;
    int16 cy;
    // The control ID (a DWORD in the extended template, a WORD otherwise)
    uint32 id;
    // The window class: an ordinal for a predefined class (0x80 button,
    // 0x81 edit, 0x82 static, 0x83 listbox, 0x84 scrollbar, 0x85 combobox)
    cResName windowClass;
    // The initial text or the ordinal of an icon
    cResName title;
    // The creation data (extra data passed to WM_CREATE), copied as bytes
    cArray<uint8> creationData;
};

/*
 * A dialog resource: DIALOG (DLGTEMPLATE) or DIALOGEX (DLGTEMPLATEEX).
 */
struct cResDialog {
    cResDialog();

    // True for a DLGTEMPLATEEX
    bool extended;
    // DLGTEMPLATEEX: helpID. Always 0 for DLGTEMPLATE
    uint32 helpId;
    uint32 exStyle;
    uint32 style;
    // The number of controls declared in the template
    uint16 itemCount;
    int16 x;
    int16 y;
    int16 cx;
    int16 cy;
    // The menu resource name, or none
    cResName menu;
    // The window class of the dialog, or none for the default (#32770)
    cResName windowClass;
    // The caption (may be empty)
    cArray<uint16> title;
    // True when DS_SETFONT is set in the style, and the font fields are valid
    bool hasFont;
    uint16 pointSize;
    // DLGTEMPLATEEX only. 0 for DLGTEMPLATE
    uint16 weight;
    uint8 italic;
    uint8 charset;
    cArray<uint16> typeface;
    // The controls, in template order
    cList<cResDialogItem> items;
};

/*
 * One ACCELTABLEENTRY of an accelerator table.
 */
struct cResAccelerator {
    cResAccelerator();

    // The FVIRTKEY, FNOINVERT, FSHIFT, FCONTROL and FALT flags
    uint16 flags;
    // The virtual key code (FVIRTKEY) or the ASCII code
    uint16 key;
    // The command ID sent in WM_COMMAND
    uint16 command;
};

/*
 * One string of a string table. The ID is the block number times 16 minus
 * 16 plus the index in the block.
 */
struct cResString {
    cResString();

    uint16 id;
    cArray<uint16> text;
};

/*
 * One entry of a GROUP_ICON or GROUP_CURSOR directory. The width and height
 * are stored as they are: for a cursor the height is twice the image height
 * (XOR and AND masks), and for an icon a value of 0 means 256. For a cursor
 * the planes and bitCount fields are not the image format.
 */
struct cResGroupEntry {
    cResGroupEntry();

    // Raw width and height. For icons a value of 0 means 256
    uint16 width;
    uint16 height;
    // Icons only: the colour count (0 for 256 or more colours)
    uint8 colorCount;
    uint16 planes;
    uint16 bitCount;
    // The size of the RT_ICON or RT_CURSOR resource
    uint32 bytesInResource;
    // The ID of the RT_ICON or RT_CURSOR resource
    uint16 id;
};

/*
 * A GROUP_ICON (cursor == false) or GROUP_CURSOR (cursor == true) directory.
 */
struct cResGroup {
    cResGroup();

    bool cursor;
    cList<cResGroupEntry> entries;
};

/*
 * The layout of a DIB (device independent bitmap) inside a resource, given as
 * offsets from the start of the resource data. There is no BITMAPFILEHEADER.
 */
struct cResDib {
    cResDib();

    // The header size: 12 (BITMAPCOREHEADER) or 40 and above (info headers)
    uint32 headerSize;
    // The width in pixels
    uint32 width;
    // The height in pixels, as stored: negative for a top-down bitmap. For an
    // icon or a cursor the stored height is twice the image height
    int32 height;
    uint16 planes;
    uint16 bitCount;
    // BI_RGB (0), BI_RLE8 (1), BI_RLE4 (2) or BI_BITFIELDS (3)
    uint32 compression;
    // The number of palette entries, and the size of each one (3 or 4 bytes)
    uint32 paletteEntries;
    uint32 paletteEntrySize;
    uint32 paletteOffset;
    // The pixel data (the XOR mask for an icon or a cursor)
    uint32 bitsOffset;
    uint32 bitsSize;
    // The AND mask of an icon or a cursor (none for a bitmap)
    uint32 maskOffset;
    uint32 maskSize;
};

/*
 * An RT_ICON or RT_CURSOR image. A cursor has a hotspot; an image may be a PNG
 * (Windows Vista and later), in which case only pngOffset/pngSize are set.
 */
struct cResImage {
    cResImage();

    bool cursor;
    uint16 hotspotX;
    uint16 hotspotY;
    bool isPng;
    uint32 pngOffset;
    uint32 pngSize;
    // Valid when isPng is false
    cResDib dib;
};

/*
 * One node of a VS_VERSIONINFO tree. A text value (wType 1) is in 'text', a
 * binary value (wType 0) in 'binary'.
 */
struct cResVersionNode {
    cResVersionNode();

    cArray<uint16> key;
    bool isText;
    cArray<uint16> text;
    cArray<uint8> binary;
    cList<cResVersionNode> children;
};

/*
 * VS_FIXEDFILEINFO: the fixed part of the version resource.
 */
struct cResFixedFileInfo {
    cResFixedFileInfo();

    uint32 fileVersionMS;
    uint32 fileVersionLS;
    uint32 productVersionMS;
    uint32 productVersionLS;
    uint32 fileFlagsMask;
    uint32 fileFlags;
    uint32 fileOS;
    uint32 fileType;
    uint32 fileSubtype;
    uint32 fileDateMS;
    uint32 fileDateLS;
};

/*
 * An RT_VERSION resource.
 */
struct cResVersion {
    cResVersion();

    // The VS_VERSIONINFO root node (key "VS_VERSION_INFO")
    cResVersionNode root;
    // True when the root holds a valid VS_FIXEDFILEINFO
    bool hasFixed;
    cResFixedFileInfo fixed;
};

/*
 * The parsers. Each one clears its output and fills it from the buffer.
 */
class cResourceParser {
public:
    // RT_MENU. Detects MENU and MENUEX from the header
    static void parseMenu(const uint8* data, uint size, cResMenu& menu);

    // RT_DIALOG. Detects DIALOG and DIALOGEX from the header
    static void parseDialog(const uint8* data, uint size, cResDialog& dialog);

    // RT_ACCELERATOR: the entries up to the one with FLAST set
    static void parseAccelerators(const uint8* data, uint size,
                                  cList<cResAccelerator>& table);

    // RT_STRING: one block of 16 strings. 'blockId' is the integer name of the
    // resource (1 for IDs 0..15, 2 for 16..31, ...)
    static void parseStringTable(const uint8* data, uint size, uint16 blockId,
                                 cList<cResString>& strings);

    // RT_GROUP_ICON (cursor == false) or RT_GROUP_CURSOR (cursor == true)
    static void parseGroup(const uint8* data, uint size, bool cursor,
                           cResGroup& group);

    // RT_ICON
    static void parseIcon(const uint8* data, uint size, cResImage& image);

    // RT_CURSOR: the hotspot, then the image
    static void parseCursor(const uint8* data, uint size, cResImage& image);

    // RT_BITMAP: a DIB without the file header
    static void parseBitmap(const uint8* data, uint size, cResDib& dib);

    // RT_VERSION
    static void parseVersion(const uint8* data, uint size, cResVersion& version);
};

#endif // __TBA_PE_RESOURCE_FORMATS_H

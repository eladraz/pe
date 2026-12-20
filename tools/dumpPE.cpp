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
 * dumpPE.cpp
 *
 * The main entry point of the application
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#include "xStl/types.h"
#include "xStl/remoteAddress.h"
#include "xStl/data/char.h"
#include "xStl/data/string.h"
#include "xStl/data/list.h"
#include "xStl/data/array.h"
#include "xStl/data/datastream.h"
#include "xStl/except/trace.h"
#include "xStl/except/exception.h"
#include "xStl/stream/traceStream.h"
#include "xStl/stream/fileStream.h"
#include "xStl/stream/ioStream.h"
#include "xStl/os/virtualMemoryAccesser.h"
#include "xStl/os/threadUnsafeMemoryAccesser.h"
#include "xStl/stream/memoryAccesserStream.h"
#include "pe/peFile.h"
#include "pe/dosheader.h"
#include "pe/ntheader.h"
#include "pe/ntDirExport.h"
#include "pe/ntDirImport.h"
#include "pe/ntDirReloc.h"
#include "pe/ntDirDelayImport.h"
#include "pe/ntDirTls.h"
#include "pe/ntDirResource.h"
#include "pe/resourceFormats.h"

/*
 * Returns the human readable name of an IMAGE_FILE_MACHINE_* value.
 */
static const char* getMachineName(uint16 machine)
{
    switch (machine)
    {
    case IMAGE_FILE_MACHINE_I386:    return "Intel 32 bit";
    case IMAGE_FILE_MACHINE_AMD64:   return "AMD64 (x64)";
    case IMAGE_FILE_MACHINE_ARM64:   return "ARM 64 bit";
    case IMAGE_FILE_MACHINE_RISCV32: return "RISC-V 32";
    case IMAGE_FILE_MACHINE_RISCV64: return "RISC-V 64";
    case IMAGE_FILE_MACHINE_RISCV128: return "RISC-V 128";
    default:                         return "Unknown";
    }
}

/*
 * Returns the name of an IMAGE_REL_BASED_* value that the reloc parser keeps.
 */
static const char* getRelocTypeName(uint16 type)
{
    switch (type)
    {
    case IMAGE_REL_BASED_HIGHLOW: return "HIGHLOW";
    case IMAGE_REL_BASED_DIR64:   return "DIR64";
    default:                      return "UNKNOWN";
    }
}

/*
 * Returns the name of a predefined resource type (RT_*), or NULL.
 */
static const char* getResourceTypeName(uint16 type)
{
    switch (type)
    {
    case cNtDirResource::RESTYPE_CURSOR:       return "RT_CURSOR";
    case cNtDirResource::RESTYPE_BITMAP:       return "RT_BITMAP";
    case cNtDirResource::RESTYPE_ICON:         return "RT_ICON";
    case cNtDirResource::RESTYPE_MENU:         return "RT_MENU";
    case cNtDirResource::RESTYPE_DIALOG:       return "RT_DIALOG";
    case cNtDirResource::RESTYPE_STRING:       return "RT_STRING";
    case cNtDirResource::RESTYPE_FONTDIR:      return "RT_FONTDIR";
    case cNtDirResource::RESTYPE_FONT:         return "RT_FONT";
    case cNtDirResource::RESTYPE_ACCELERATOR:  return "RT_ACCELERATOR";
    case cNtDirResource::RESTYPE_RCDATA:       return "RT_RCDATA";
    case cNtDirResource::RESTYPE_MESSAGETABLE: return "RT_MESSAGETABLE";
    case cNtDirResource::RESTYPE_GROUP_CURSOR: return "RT_GROUP_CURSOR";
    case cNtDirResource::RESTYPE_GROUP_ICON:   return "RT_GROUP_ICON";
    case cNtDirResource::RESTYPE_VERSION:      return "RT_VERSION";
    case cNtDirResource::RESTYPE_MANIFEST:     return "RT_MANIFEST";
    default:                               return NULL;
    }
}

/*
 * Prints a resource identifier: an integer ID, or a name in ASCII ('?' for
 * the characters outside ASCII).
 */
static void printResId(const cNtDirResource::Id& id)
{
    if (!id.isString)
    {
        cout << (uint)id.id;
        return;
    }
    cout << '"';
    for (uint i = 0; i < id.name.getSize(); i++)
        cout << (char)(id.name[i] < 128 ? id.name[i] : '?');
    cout << '"';
}

/*
 * Prints a UTF-16 string as ASCII, with '?' for the characters outside ASCII.
 */
static void printWide(const cArray<uint16>& text)
{
    for (uint i = 0; i < text.getSize(); i++)
        cout << (char)(text[i] < 128 ? text[i] : '?');
}

/*
 * Returns the indentation of a nesting level: two spaces per level.
 */
static cString indentOf(uint depth)
{
    return cString::dup(cString(" "), depth * 2);
}

/*
 * Prints a menu item and, for a popup, its submenu.
 */
static void printMenuItems(const cList<cResMenuItem>& items, uint depth)
{
    cList<cResMenuItem>::iterator item = items.begin();
    for (; item != items.end(); ++item)
    {
        cout << indentOf(depth);
        if ((*item).popup)
        {
            cout << "POPUP \"";
            printWide((*item).text);
            cout << "\" id=" << (uint)(*item).id << endl;
            printMenuItems((*item).children, depth + 1);
        } else if (((*item).id == 0) && ((*item).text.getSize() == 0))
        {
            cout << "SEPARATOR" << endl;
        } else
        {
            cout << "ITEM \"";
            printWide((*item).text);
            cout << "\" id=" << (uint)(*item).id << endl;
        }
    }
}

/*
 * Prints a VS_VERSIONINFO subtree: the key of each node, and the value of a
 * text node.
 */
static void printVersionNodes(const cList<cResVersionNode>& nodes, uint depth)
{
    cList<cResVersionNode>::iterator node = nodes.begin();
    for (; node != nodes.end(); ++node)
    {
        cout << indentOf(depth) << "\"";
        printWide((*node).key);
        cout << "\"";
        if ((*node).isText && (*node).text.getSize() > 0)
        {
            cout << " = \"";
            printWide((*node).text);
            cout << "\"";
        } else if (!(*node).isText && (*node).binary.getSize() > 0)
            cout << " = " << (*node).binary.getSize() << " bytes";
        cout << endl;
        printVersionNodes((*node).children, depth + 1);
    }
}

/*
 * Prints the decoded content of a resource leaf. A malformed resource prints
 * the error and does not stop the dump.
 */
static void printResourceSummary(uint type, const cNtDirResource::Id& name,
                                 const cArray<uint8>& bytes, uint depth)
{
    const uint8* data = bytes.getBuffer();
    uint size = bytes.getSize();
    try
    {
        switch (type)
        {
        case cNtDirResource::RESTYPE_MENU:
        {
            cResMenu menu;
            cResourceParser::parseMenu(data, size, menu);
            cout << indentOf(depth) << (menu.extended ? "MENUEX" : "MENU") << endl;
            printMenuItems(menu.items, depth + 1);
            break;
        }
        case cNtDirResource::RESTYPE_DIALOG:
        {
            cResDialog dialog;
            cResourceParser::parseDialog(data, size, dialog);
            cout << indentOf(depth) << (dialog.extended ? "DIALOGEX" : "DIALOG")
                 << " at " << dialog.x << "," << dialog.y << " size "
                 << dialog.cx << "x" << dialog.cy << " controls="
                 << dialog.items.length() << " caption=\"";
            printWide(dialog.title);
            cout << "\"";
            if (dialog.hasFont)
            {
                cout << " font=" << (uint)dialog.pointSize << " \"";
                printWide(dialog.typeface);
                cout << "\"";
            }
            cout << endl;
            cList<cResDialogItem>::iterator item = dialog.items.begin();
            for (; item != dialog.items.end(); ++item)
            {
                cout << indentOf(depth) << "  control id=" << (*item).id << " style=" << HEXDWORD((*item).style);
                cout << " title=";
                if ((*item).title.kind == cResName::STRING)
                {
                    cout << '"';
                    printWide((*item).title.text);
                    cout << '"';
                } else if ((*item).title.kind == cResName::ORDINAL)
                    cout << "#" << (uint)(*item).title.ordinal;
                else
                    cout << "-";
                cout << " class=";
                if ((*item).windowClass.kind == cResName::ORDINAL)
                    cout << "#" << (uint)(*item).windowClass.ordinal;
                else if ((*item).windowClass.kind == cResName::STRING)
                {
                    cout << '"';
                    printWide((*item).windowClass.text);
                    cout << '"';
                } else
                    cout << "-";
                cout << endl;
            }
            break;
        }
        case cNtDirResource::RESTYPE_ACCELERATOR:
        {
            cList<cResAccelerator> table;
            cResourceParser::parseAccelerators(data, size, table);
            cout << indentOf(depth) << "ACCELERATORS entries=" << table.length() << endl;
            cList<cResAccelerator>::iterator entry = table.begin();
            for (; entry != table.end(); ++entry)
            {
                cout << indentOf(depth) << "  key=" << HEXWORD((*entry).key) << " flags="
                     << HEXWORD((*entry).flags) << " command=" << (uint)(*entry).command << endl;
            }
            break;
        }
        case cNtDirResource::RESTYPE_STRING:
        {
            cList<cResString> strings;
            cResourceParser::parseStringTable(data, size, name.isString ? 1 : name.id, strings);
            cList<cResString>::iterator str = strings.begin();
            for (; str != strings.end(); ++str)
            {
                if ((*str).text.getSize() == 0)
                    continue;
                cout << indentOf(depth) << "  [" << (uint)(*str).id << "] \"";
                printWide((*str).text);
                cout << "\"" << endl;
            }
            break;
        }
        case cNtDirResource::RESTYPE_GROUP_ICON:
        case cNtDirResource::RESTYPE_GROUP_CURSOR:
        {
            bool cursor = (type == cNtDirResource::RESTYPE_GROUP_CURSOR);
            cResGroup group;
            cResourceParser::parseGroup(data, size, cursor, group);
            cout << indentOf(depth) << (cursor ? "GROUP_CURSOR" : "GROUP_ICON")
                 << " entries=" << group.entries.length() << endl;
            cList<cResGroupEntry>::iterator entry = group.entries.begin();
            for (; entry != group.entries.end(); ++entry)
            {
                cout << indentOf(depth) << "  " << (uint)(*entry).width << "x" << (uint)(*entry).height
                     << " bpp=" << (uint)(*entry).bitCount << " bytes=" << (*entry).bytesInResource
                     << " id=" << (uint)(*entry).id << endl;
            }
            break;
        }
        case cNtDirResource::RESTYPE_ICON:
        case cNtDirResource::RESTYPE_CURSOR:
        {
            cResImage image;
            if (type == cNtDirResource::RESTYPE_CURSOR)
                cResourceParser::parseCursor(data, size, image);
            else
                cResourceParser::parseIcon(data, size, image);
            if (image.isPng)
            {
                cout << indentOf(depth) << "PNG " << image.pngSize << " bytes" << endl;
                break;
            }
            cout << indentOf(depth) << "DIB " << (uint)image.dib.width << "x" << (uint)(image.dib.height / 2)
                 << " bpp=" << (uint)image.dib.bitCount << " mask=" << image.dib.maskSize << " bytes";
            if (image.cursor)
                cout << " hotspot=" << (uint)image.hotspotX << "," << (uint)image.hotspotY;
            cout << endl;
            break;
        }
        case cNtDirResource::RESTYPE_BITMAP:
        {
            cResDib dib;
            cResourceParser::parseBitmap(data, size, dib);
            cout << indentOf(depth) << "DIB " << dib.width << "x" << (dib.height < 0 ? -dib.height : dib.height)
                 << " bpp=" << (uint)dib.bitCount << " palette=" << dib.paletteEntries
                 << " pixels=" << dib.bitsSize << " bytes" << endl;
            break;
        }
        case cNtDirResource::RESTYPE_VERSION:
        {
            cResVersion version;
            cResourceParser::parseVersion(data, size, version);
            if (version.hasFixed)
            {
                cout << indentOf(depth) << "FILEVERSION " << (version.fixed.fileVersionMS >> 16) << "."
                     << (version.fixed.fileVersionMS & 0xFFFF) << "."
                     << (version.fixed.fileVersionLS >> 16) << "."
                     << (version.fixed.fileVersionLS & 0xFFFF) << endl;
            }
            printVersionNodes(version.root.children, depth);
            break;
        }
        default:
            cout << indentOf(depth) << size << " bytes" << endl;
            break;
        }
    }
    catch (cException& e)
    {
        cout << indentOf(depth) << "(malformed: " << size << " bytes)" << endl;
    }
}

/*
 * Prints the resource tree: type, name and language levels, then the leaves
 * with their size, code page and decoded summary.
 */
static void printResources(const cNtDirResource& resources)
{
    cout << "Resources:" << endl;
    const cList<cNtDirResource::TypeNode>& types = resources.getTypes();
    cList<cNtDirResource::TypeNode>::iterator type = types.begin();
    for (; type != types.end(); ++type)
    {
        cout << "  ";
        const char* typeName = (*type).type.isString ? NULL :
                               getResourceTypeName((*type).type.id);
        if (typeName != NULL)
            cout << typeName << " (" << (uint)(*type).type.id << ")";
        else
            printResId((*type).type);
        cout << endl;

        cList<cNtDirResource::NameNode>::iterator name = (*type).names.begin();
        for (; name != (*type).names.end(); ++name)
        {
            cout << "    name ";
            printResId((*name).name);
            cout << endl;

            cList<cNtDirResource::LanguageNode>::iterator lang = (*name).languages.begin();
            for (; lang != (*name).languages.end(); ++lang)
            {
                cout << "      lang " << HEXWORD((*lang).language.isString ? 0 : (*lang).language.id)
                     << " size=" << (*lang).data.size << " codepage=" << (*lang).data.codePage
                     << " rva=" << HEXDWORD((*lang).data.rva) << endl;
                if (!(*type).type.isString)
                    printResourceSummary((*type).type.id, (*name).name,
                                         (*lang).data.bytes, 4);
            }
        }
    }
}

/*
 * Prints the delay-load import table.
 */
static void printDelayImports(const cNtHeader& ntFile)
{
    cNtDirDelayImport delay(ntFile);
    cout << "Delay imports:" << endl;
    const cList<cNtDirDelayImport::Module>& modules = delay.getModules();
    cList<cNtDirDelayImport::Module>::iterator module = modules.begin();
    for (; module != modules.end(); ++module)
    {
        cout << "  " << (*module).name << (((*module).attributes & 1) ? " (v2)" : " (v1)")
             << " iat=" << HEXQWORD(ntFile.getImageBase() + (*module).importAddressTableRva)
             << " int=" << HEXQWORD(ntFile.getImageBase() + (*module).importNameTableRva) << endl;
        cList<cNtDirImport::Entry>::iterator entry = (*module).entries.begin();
        for (; entry != (*module).entries.end(); ++entry)
        {
            cout << "    ";
            if ((*entry).byOrdinal)
                cout << "#" << (uint)(*entry).ordinal;
            else
                cout << (*entry).name;
            cout << " iat=" << HEXDWORD(ntFile.getImageBase() + (*entry).iatRva) << endl;
        }
    }
}

/*
 * Prints the TLS directory.
 */
static void printTls(const cNtHeader& ntFile)
{
    cNtDirTls tls(ntFile);
    cout << "TLS:" << endl;
    if (!tls.isPresent())
    {
        cout << "  (none)" << endl;
        return;
    }
    cout << "  " << (tls.is64bit() ? "PE32+" : "PE32") << endl;
    cout << "  template=" << HEXQWORD(tls.getStartAddressOfRawData()) << "-"
         << HEXQWORD(tls.getEndAddressOfRawData()) << endl;
    cout << "  index=" << HEXQWORD(tls.getAddressOfIndex()) << endl;
    cout << "  callbacks=" << HEXQWORD(tls.getAddressOfCallBacks())
         << " count=" << tls.getCallbacks().getSize() << endl;
    for (uint i = 0; i < tls.getCallbacks().getSize(); i++)
        cout << "    " << HEXQWORD(tls.getCallbacks()[i]) << endl;
    cout << "  zerofill=" << tls.getSizeOfZeroFill()
         << " characteristics=" << HEXDWORD(tls.getCharacteristics()) << endl;
}

/*
 * The main entry point. Captures all unexpected exceptions and make sure
 * that the application will notify the programmer.
 *
 * Invoke a call to the following modules:
 *   1.
 *
 */
int main(const int argc, const char** argv)
{
    XSTL_TRY
    {
        // Usage: dumpPE [-r | --resources | --delay | --tls] <filename>
        //   -r          print only the base relocations, one "RELOC <type> 0x<rva>"
        //               line per entry (HIGHLOW or DIR64)
        //   --resources print the resource tree, with a summary of each leaf
        //   --delay     print the delay-load imports
        //   --tls       print the TLS directory
        enum { MODE_DEFAULT, MODE_RELOCS, MODE_RESOURCES, MODE_DELAY, MODE_TLS };
        uint mode = MODE_DEFAULT;
        const char* fileName = NULL;
        if (argc == 3 && strcmp(argv[1], "-r") == 0)
            mode = MODE_RELOCS;
        else if (argc == 3 && strcmp(argv[1], "--resources") == 0)
            mode = MODE_RESOURCES;
        else if (argc == 3 && strcmp(argv[1], "--delay") == 0)
            mode = MODE_DELAY;
        else if (argc == 3 && strcmp(argv[1], "--tls") == 0)
            mode = MODE_TLS;
        if (mode != MODE_DEFAULT)
            fileName = argv[2];
        else if (argc == 2)
            fileName = argv[1];
        if (fileName == NULL)
        {
            cout << "Usage: dumpPE [-r | --resources | --delay | --tls] <filename>" << endl;
            return RC_ERROR;
        }
        bool relocsOnly = (mode == MODE_RELOCS);

        // Load a file
        cFileStream peFileStream(fileName);

        // Load from memory
        /*
        addressNumericValue lib =
            getNumeric(LoadLibrary(XSTL_STRING("KERNEL32.DLL")));
        cVirtualMemoryAccesserPtr currentMap(new cThreadUnsafeMemoryAccesser());
        uint size = cPeFile::getImageSize(currentMap, lib);
        cMemoryAccesserStream peFileStream(currentMap, lib, lib + size);
        */

        // Read the PE
        cDosHeader dosFile(peFileStream, false);
        XSTL_TRY
        {
            uint32 id;
            peFileStream.seek(dosFile.e_lfanew, basicInput::IO_SEEK_SET);
            peFileStream.pipeRead(&id ,sizeof(id));
            CHECK(id == IMAGE_NT_SIGNATURE);
            peFileStream.seek(dosFile.e_lfanew, basicInput::IO_SEEK_SET);
        } XSTL_CATCH_ALL
        {
            cout << "No PE file!" << endl;
            return RC_ERROR;
        }

        cNtHeader ntFile(peFileStream);

        if (mode == MODE_RESOURCES)
        {
            // A PE without a resource directory has an empty tree
            cNtDirResource resources;
            resources.readDirectory(ntFile);
            printResources(resources);
            return RC_OK;
        }
        if (mode == MODE_DELAY)
        {
            printDelayImports(ntFile);
            return RC_OK;
        }
        if (mode == MODE_TLS)
        {
            printTls(ntFile);
            return RC_OK;
        }

        if (relocsOnly)
        {
            // A PE without a base relocation directory has no RELOC lines
            cNtDirReloc reloc_dir;
            if (ntFile.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size != 0)
                reloc_dir.readDirectory(ntFile);
            const cNtDirReloc::RelocTable& relocs = reloc_dir.getRelocArray();
            for (uint i = 0; i < relocs.getSize(); i++)
            {
                cout << "RELOC " << getRelocTypeName(relocs[i].m_type)
                     << " 0x" << HEXDWORD(NR_ADDRESS(relocs[i].m_offsetAddress)) << endl;
            }
            return RC_OK;
        }

        cout << "Machine: " << getMachineName(ntFile.FileHeader.Machine)
             << " (" << HEXWORD(ntFile.FileHeader.Machine) << ")" << endl;

        // Read the export-table, if the image has one
        cNtDirExport export_dir;
        if (ntFile.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size != 0)
            export_dir.readDirectory(ntFile);

        //cout << export_dir;
        /**/
        addressNumericValue lib = 0x400000;
        for (uint i = 0; i < export_dir.getExportArray().getSize(); i++)
        {
            cout << "  "    << HEXADDRESS(NR_ADDRESS(export_dir.getExportArray()[i].m_address) + lib)
                 << "     " << HEXWORD (export_dir.getExportArray()[i].m_ordinal)
                 << "  ";
            if (export_dir.getExportArray()[i].m_isName)
                cout << export_dir.getExportArray()[i].m_name;
            if (export_dir.getExportArray()[i].m_isForwarder)
                cout << " -> " << export_dir.getExportArray()[i].m_forwarder;
            cout << endl;
        }
        #ifdef XSTL_WINDOWS
        uint32 addr = getNumeric(&ReadFileEx);
        cout << "7C8384C5 ReadFileEx -   " << HEXDWORD(addr) << endl;
        #endif
        /**/

        // Read the import-table
        cNtDirImport import_dir(ntFile);
        uint64 imageBase = ntFile.getImageBase();
        cout << "Imports:" << endl;
        const cList<cNtDirImport::Module>& modules = import_dir.getModules();
        cList<cNtDirImport::Module>::iterator module = modules.begin();
        for (; module != modules.end(); ++module)
        {
            const cList<cNtDirImport::Entry>& entries = (*module).entries;
            cList<cNtDirImport::Entry>::iterator entry = entries.begin();
            for (; entry != entries.end(); ++entry)
            {
                cout << "  " << (*module).name << "!";
                if ((*entry).byOrdinal)
                    cout << "#" << (uint)(*entry).ordinal;
                else
                    cout << (*entry).name;
                cout << " iat=" << HEXQWORD(imageBase + (*entry).iatRva) << endl;
            }
        }
        return RC_OK;
    }
    XSTL_CATCH(cException& e)
    {
        // Print the exception
        e.print();
        return RC_ERROR;
    }
    XSTL_CATCH_ALL
    {
        TRACE(TRACE_VERY_HIGH,
                XSTL_STRING("Unknwon exceptions caught at main()..."));
        return RC_ERROR;
    }
}

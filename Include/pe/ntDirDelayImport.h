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
 * ntDirDelayImport.h
 *
 * Operation over the PE delay-load import table
 * (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT).
 *
 * Both descriptor versions are read: RVA based (version 2, Attributes bit 0)
 * and the old virtual address based one (version 1). The entries use the same
 * layout as the import table (cNtDirImport::Entry). Every RVA is translated
 * through the section table and bounds-checked; a malformed table throws
 * cException.
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#ifndef __TBA_PE_NT_DIRECTORY_DELAY_IMPORT_H
#define __TBA_PE_NT_DIRECTORY_DELAY_IMPORT_H

#include "xStl/types.h"
#include "xStl/data/list.h"
#include "xStl/data/string.h"
#include "pe/ntdir.h"
#include "pe/ntheader.h"
#include "pe/ntDirImport.h"

/*
 * Reads the delay-load import directory of a PE image.
 */
class cNtDirDelayImport : public cNtDirectory {
public:
    /*
     * One delay-loaded module (DLL) and the symbols imported from it.
     */
    struct Module {
        // The name of the DLL, e.g. "user32.dll"
        cString name;
        // The Attributes of the descriptor. Bit 0 set: version 2 (RVA based)
        uint32 attributes;
        // The RVA of the IAT, the slots the loader fills in when the DLL is loaded
        uint32 importAddressTableRva;
        // The RVA of the ILT (the names or ordinals of the symbols)
        uint32 importNameTableRva;
        // The RVA of the bound IAT and of the unload table (0 when absent)
        uint32 boundImportAddressTableRva;
        uint32 unloadInformationTableRva;
        // The TimeDateStamp of the descriptor (0 when not bound)
        uint32 timeDateStamp;
        // All the symbols imported from this module
        cList<cNtDirImport::Entry> entries;
    };

    /*
     * Default constructor. Creates an empty table.
     */
    cNtDirDelayImport();

    /*
     * Read the delay-load import directory from a PE image.
     *
     * Throw cException if the table is malformed.
     */
    cNtDirDelayImport(const cNtHeader& header);

    /*
     * See cNtDirectory::isMyDir
     * Return true on the IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
     */
    virtual bool isMyDir(uint directoryTypeIndex);

    /*
     * See cNtDirectory::readDirectory
     *
     * An image without a delay-load table yields an empty module list.
     */
    virtual void readDirectory(const cNtHeader& image,
                               uint directoryTypeIndex = UNKNOWNDIR);

    /*
     * Returns the delay-loaded modules, in the order of the descriptors.
     */
    const cList<Module>& getModules() const;

private:
    // Deny copy-constructor and operator =
    cNtDirDelayImport(const cNtDirDelayImport& other);
    cNtDirDelayImport& operator = (const cNtDirDelayImport& other);

    // The delay-loaded modules
    cList<Module> m_modules;
};

#endif // __TBA_PE_NT_DIRECTORY_DELAY_IMPORT_H

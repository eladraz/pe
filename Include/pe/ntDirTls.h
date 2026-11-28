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
 * ntDirTls.h
 *
 * Operation over the PE thread-local storage directory
 * (IMAGE_DIRECTORY_ENTRY_TLS). Reads both IMAGE_TLS_DIRECTORY32 (PE32) and
 * IMAGE_TLS_DIRECTORY64 (PE32+).
 *
 * The address fields are virtual addresses, as stored in the image; subtract
 * the image base to get RVAs.
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#ifndef __TBA_PE_NT_DIRECTORY_TLS_H
#define __TBA_PE_NT_DIRECTORY_TLS_H

#include "xStl/types.h"
#include "xStl/data/array.h"
#include "pe/ntdir.h"
#include "pe/ntheader.h"

class cNtDirTls : public cNtDirectory {
public:
    // Upper bound for the TLS callbacks of one image
    enum { MAX_CALLBACKS = 1024 };

    /*
     * Default constructor. Creates an empty (absent) TLS directory.
     */
    cNtDirTls();

    /*
     * Read the TLS directory from a PE image.
     *
     * Throw cException if the directory or its callback table is malformed.
     */
    cNtDirTls(const cNtHeader& header);

    /*
     * See cNtDirectory::isMyDir
     * Return true on the IMAGE_DIRECTORY_ENTRY_TLS
     */
    virtual bool isMyDir(uint directoryTypeIndex);

    /*
     * See cNtDirectory::readDirectory
     *
     * An image without a TLS directory leaves isPresent() false.
     */
    virtual void readDirectory(const cNtHeader& image,
                               uint directoryTypeIndex = UNKNOWNDIR);

    // True if the image has a TLS directory
    bool isPresent() const;

    // True for IMAGE_TLS_DIRECTORY64 (PE32+), false for IMAGE_TLS_DIRECTORY32
    bool is64bit() const;

    // The template of the TLS data (virtual addresses)
    uint64 getStartAddressOfRawData() const;
    uint64 getEndAddressOfRawData() const;

    // The virtual address of the variable that holds the TLS index
    uint64 getAddressOfIndex() const;

    // The virtual address of the callback array (0 when there is none)
    uint64 getAddressOfCallBacks() const;

    // The number of zero bytes after the template, and the characteristics
    uint32 getSizeOfZeroFill() const;
    uint32 getCharacteristics() const;

    // The virtual addresses of the callbacks, in table order. The zero
    // terminator is not included.
    const cArray<uint64>& getCallbacks() const;

private:
    // Deny copy-constructor and operator =
    cNtDirTls(const cNtDirTls& other);
    cNtDirTls& operator = (const cNtDirTls& other);

    bool m_present;
    bool m_is64bit;
    uint64 m_startAddressOfRawData;
    uint64 m_endAddressOfRawData;
    uint64 m_addressOfIndex;
    uint64 m_addressOfCallBacks;
    uint32 m_sizeOfZeroFill;
    uint32 m_characteristics;
    cArray<uint64> m_callbacks;
};

#endif // __TBA_PE_NT_DIRECTORY_TLS_H

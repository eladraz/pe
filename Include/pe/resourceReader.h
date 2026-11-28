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
 * resourceReader.h
 *
 * Bounds-checked little-endian reader over a byte buffer. It has no dependency
 * on the PE image, so the resource format parsers can run on any buffer.
 * Every read that would pass the end of the buffer throws cException.
 *
 * Author: Elad Raz <e@eladraz.com>
 */
#ifndef __TBA_PE_RESOURCE_READER_H
#define __TBA_PE_RESOURCE_READER_H

#include "xStl/types.h"
#include "xStl/data/array.h"
#include "xStl/except/exception.h"

class cResourceReader {
public:
    /*
     * data - The buffer to read (not copied, must outlive the reader).
     * size - The size of the buffer in bytes.
     */
    cResourceReader(const uint8* data, uint size)
        : m_data(data), m_size(size), m_pos(0)
    {
    }

    // Total size of the buffer
    uint size() const { return m_size; }

    // Current offset from the start of the buffer
    uint tell() const { return m_pos; }

    // The buffer itself
    const uint8* data() const { return m_data; }

    // Moves to an absolute offset. The offset may be the end of the buffer.
    void seek(uint offset)
    {
        CHECK_MSG(offset <= m_size, "resource: offset outside the buffer");
        m_pos = offset;
    }

    // Skips 'count' bytes.
    void skip(uint count)
    {
        need(count);
        m_pos += count;
    }

    // Moves to the next WORD boundary of the buffer.
    void align2()
    {
        alignTo(2);
    }

    // Moves to the next DWORD boundary of the buffer.
    void align4()
    {
        alignTo(4);
    }

    // Returns true when no byte is left.
    bool atEnd() const { return m_pos == m_size; }

    uint8 readUint8()
    {
        need(1);
        return m_data[m_pos++];
    }

    uint16 readUint16()
    {
        need(2);
        uint16 value = (uint16)(m_data[m_pos] | (m_data[m_pos + 1] << 8));
        m_pos += 2;
        return value;
    }

    uint32 readUint32()
    {
        need(4);
        uint32 value = (uint32)m_data[m_pos] |
                       ((uint32)m_data[m_pos + 1] << 8) |
                       ((uint32)m_data[m_pos + 2] << 16) |
                       ((uint32)m_data[m_pos + 3] << 24);
        m_pos += 4;
        return value;
    }

    // Copies 'count' bytes to 'out'.
    void readBytes(uint8* out, uint count)
    {
        need(count);
        for (uint i = 0; i < count; i++)
            out[i] = m_data[m_pos + i];
        m_pos += count;
    }

    // Reads 'count' UTF-16 code units into 'out' (replacing its content).
    void readWideChars(cArray<uint16>& out, uint count)
    {
        need(count * 2);
        out.changeSize(count);
        for (uint i = 0; i < count; i++)
            out[i] = readUint16();
    }

    // Reads a null-terminated UTF-16 string. The terminator is consumed and not
    // returned.
    void readWideString(cArray<uint16>& out)
    {
        cArray<uint16> chars;
        for (;;)
        {
            uint16 ch = readUint16();
            if (ch == 0)
                break;
            chars.append(ch);
        }
        out = chars;
    }

private:
    // Moves forward to the next multiple of 'boundary' (a power of two).
    void alignTo(uint boundary)
    {
        uint aligned = (m_pos + boundary - 1) & ~(boundary - 1);
        CHECK_MSG(aligned >= m_pos, "resource: alignment overflow");
        // The padding after the last field may be missing at the very end
        m_pos = aligned <= m_size ? aligned : m_size;
    }

    // Throws if fewer than 'count' bytes are left.
    void need(uint64 count) const
    {
        CHECK_MSG(count <= (uint64)(m_size - m_pos),
                  "resource: read past the end of the buffer");
    }

    const uint8* m_data;
    uint m_size;
    uint m_pos;
};

#endif // __TBA_PE_RESOURCE_READER_H

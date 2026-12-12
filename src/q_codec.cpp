/*

q_codec.cpp
-----------

Copyright (C) 2017, Tomislav Karastojkovic (http://www.alepho.com).

Distributed under the FreeBSD license, see the accompanying file LICENSE or
copy at http://www.freebsd.org/copyright/freebsd-license.html.

*/


#include <boost/algorithm/string.hpp>
#include <mailio/base64.hpp>
#include <mailio/quoted_printable.hpp>
#include <mailio/q_codec.hpp>


using boost::iequals;
using std::string;
using std::vector;
using std::tuple;
using std::make_tuple;
using std::get;
using boost::to_upper_copy;


namespace mailio
{


const string q_codec::BASE64_CODEC_STR = "B";
const string q_codec::QP_CODEC_STR = "Q";


q_codec::q_codec(string::size_type line1_policy, string::size_type lines_policy) :
    codec(line1_policy, lines_policy)
{
}


vector<string> q_codec::encode(const string& text, const string& charset, codec_t method) const
{
    // TODO: The constant has to depend of the header length.
    const string::size_type Q_FLAGS_LEN = 12;
    vector<string> enc_text, text_c;
    string codec_flag;
    if (method == codec_t::BASE64)
        codec_flag = BASE64_CODEC_STR;
    else if (method == codec_t::QUOTED_PRINTABLE)
        codec_flag = QP_CODEC_STR;
    else
        throw codec_error("Bad encoding method.");

    // Encoding a text with the given line policies, as a list of lines, each line being the content of an encoded word.
    auto encode_lines = [method](const string& str, string::size_type line1_policy, string::size_type lines_policy)
    {
        if (method == codec_t::BASE64)
        {
            base64 b64(line1_policy, lines_policy);
            return b64.encode(str);
        }
        quoted_printable qp(line1_policy, lines_policy);
        qp.q_codec_mode(true);
        return qp.encode(str);
    };

    if (!iequals(charset, CHARSET_UTF8))
    {
        // Other charsets are split by bytes, as before: only UTF-8 is known to have the character boundaries.
        text_c = encode_lines(text, line1_policy_ - Q_FLAGS_LEN, lines_policy_ - Q_FLAGS_LEN);
    }
    else
    {
        // RFC 2047, section 5: each encoded word has to represent an integral number of characters. The text is split into chunks first, at the
        // UTF-8 character boundaries, and each chunk is encoded as an encoded word of its own. A chunk is what the line policy would have put
        // into the next word, shortened to the preceding character boundary, so the words never get longer than before and a text which has no
        // multibyte characters is split exactly as before.

        // Number of the bytes of the text that a line of the encoded text stands for.
        auto bytes_in_line = [method](const string& line)
        {
            string::size_type count = 0;
            if (method == codec_t::BASE64)
            {
                count = line.size() / 4 * 3;
                for (auto ch = line.rbegin(); ch != line.rend() && *ch == EQUAL_CHAR && count > 0; ch++)
                    count--;
            }
            else
            {
                for (string::size_type i = 0; i < line.size(); count++)
                    i += (line[i] == EQUAL_CHAR) ? 3 : 1;
            }
            return count;
        };

        const string::size_type no_policy = 1 << 20;
        string::size_type pos = 0;
        while (pos < text.size())
        {
            string::size_type policy = (text_c.empty() ? line1_policy_ : lines_policy_) - Q_FLAGS_LEN;
            // A line of the policy size is always filled by this many bytes, so that the first line does not end because the text does.
            vector<string> first = encode_lines(text.substr(pos, policy + 8), policy, policy);
            string::size_type chunk_len = first.empty() ? 0 : bytes_in_line(first.at(0));
            if (chunk_len == 0)
            {
                // The policy is too small for anything; keeping the old behaviour for the rest.
                vector<string> rest = encode_lines(text.substr(pos), policy, lines_policy_ - Q_FLAGS_LEN);
                text_c.insert(text_c.end(), rest.begin(), rest.end());
                break;
            }
            // Moving the end of the chunk back to the lead byte of the character, which the next chunk then starts with.
            string::size_type end = chunk_len;
            while (end > 0 && pos + end < text.size() && (static_cast<unsigned char>(text[pos + end]) & 0xc0) == 0x80 && chunk_len - end < 3)
                end--;
            if (end == 0 || (pos + end < text.size() && (static_cast<unsigned char>(text[pos + end]) & 0xc0) == 0x80))
                end = chunk_len;
            vector<string> word = encode_lines(text.substr(pos, end), no_policy, no_policy);
            text_c.insert(text_c.end(), word.begin(), word.end());
            pos += end;
        }
    }

    // TODO: Name the magic constant for Q delimiters.
    for (auto s = text_c.begin(); s != text_c.end(); s++)
        enc_text.push_back("=?" + to_upper_copy(charset) + "?" + codec_flag + "?" + *s + "?=");

    return enc_text;
}


tuple<string, string, codec::codec_t> q_codec::decode(const string& text) const
{
    string::size_type charset_pos = text.find(QUESTION_MARK_CHAR);
    if (charset_pos == string::npos)
        throw codec_error("Missing Q codec separator for charset.");
    string::size_type method_pos = text.find(QUESTION_MARK_CHAR, charset_pos + 1);
    if (method_pos == string::npos)
        throw codec_error("Missing Q codec separator for codec type.");
    string charset = to_upper_copy(text.substr(charset_pos + 1, method_pos - charset_pos - 1));
    if (charset.empty())
        throw codec_error("Missing Q codec charset.");
    string::size_type content_pos = text.find(QUESTION_MARK_CHAR, method_pos + 1);
    if (content_pos == string::npos)
        throw codec_error("Missing last Q codec separator.");
    string method = text.substr(method_pos + 1, content_pos - method_pos - 1);
    codec_t method_type;
    string text_c = text.substr(content_pos + 1);

    string dec_text;
    if (iequals(method, BASE64_CODEC_STR))
    {
        base64 b64(line1_policy_, lines_policy_);
        dec_text = b64.decode(text_c);
        method_type = codec_t::BASE64;
    }
    else if (iequals(method, QP_CODEC_STR))
    {
        dec_text = decode_qp(text_c);
        method_type = codec_t::QUOTED_PRINTABLE;
    }
    else
        throw codec_error("Bad encoding method.");

    return make_tuple(dec_text, charset, method_type);
}


tuple<string, string, codec::codec_t> q_codec::check_decode(const string& text) const
{
    string::size_type question_mark_counter = 0;
    const string::size_type QUESTION_MARKS_NO = 4;
    bool is_encoded = false;
    string dec_text, encoded_part;
    string charset = CHARSET_ASCII;
    // If there is no q encoding, then it's ascii or utf8.
    codec_t method_type = codec_t::ASCII;

    for (auto ch = text.begin(); ch != text.end(); ch++)
    {
        if (*ch == codec::QUESTION_MARK_CHAR)
            ++question_mark_counter;

        if (*ch == codec::EQUAL_CHAR && ch + 1 != text.end() && *(ch + 1) == codec::QUESTION_MARK_CHAR && !is_encoded)
            is_encoded = true;
        else if (*ch == codec::QUESTION_MARK_CHAR && ch + 1 != text.end() && *(ch + 1) == codec::EQUAL_CHAR && question_mark_counter == QUESTION_MARKS_NO)
        {
            is_encoded = false;
            question_mark_counter = 0;
            auto text_charset = decode(encoded_part);
            dec_text += get<0>(text_charset);
            charset = get<1>(text_charset);
            method_type = get<2>(text_charset);

            encoded_part.clear();
            ch++;
        }
        else if (is_encoded == true)
            encoded_part.append(1, *ch);
        else
            dec_text.append(1, *ch);
    }

    if (is_encoded && question_mark_counter < QUESTION_MARKS_NO)
        throw codec_error("Bad Q codec format.");

    return make_tuple(dec_text, charset, method_type);
}


string q_codec::decode_qp(const string& text) const
{
    quoted_printable qp(line1_policy_, lines_policy_);
    qp.q_codec_mode(true);
    vector<string> lines;
    lines.push_back(text);
    return qp.decode(lines);
}


bool q_codec::is_q_allowed(char ch) const
{
    return (ch > SPACE_CHAR && ch <= TILDE_CHAR && ch != QUESTION_MARK_CHAR);
}


} // namespace mailio

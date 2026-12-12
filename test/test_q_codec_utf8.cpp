/*
test_q_codec_utf8.cpp
---------------------

Copyright (C) 2026, Tomislav Karastojkovic (http://www.alepho.com).

Distributed under the FreeBSD license, see the accompanying file LICENSE or
copy at http://www.freebsd.org/copyright/freebsd-license.html.
*/


#define BOOST_TEST_MODULE q_codec_utf8_test

#include <boost/test/unit_test.hpp>
#include <mailio/q_codec.hpp>

#include <string>
#include <vector>


using mailio::codec;
using mailio::q_codec;
using std::string;
using std::vector;


namespace
{


/**
Checking if a string is well formed UTF-8: lead and continuation bytes in the right places, no overlong forms, no surrogates, nothing above
U+10FFFF.
**/
bool valid_utf8(const string& s)
{
    size_t i = 0;
    while (i < s.size())
    {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t len = c < 0x80 ? 1 : (c >= 0xc2 && c <= 0xdf) ? 2 : (c >= 0xe0 && c <= 0xef) ? 3 : (c >= 0xf0 && c <= 0xf4) ? 4 : 0;
        if (len == 0 || i + len > s.size())
            return false;
        for (size_t k = 1; k < len; k++)
            if ((static_cast<unsigned char>(s[i + k]) & 0xc0) != 0x80)
                return false;
        unsigned char c1 = len > 1 ? static_cast<unsigned char>(s[i + 1]) : 0;
        if ((c == 0xe0 && c1 < 0xa0) || (c == 0xed && c1 > 0x9f) || (c == 0xf0 && c1 < 0x90) || (c == 0xf4 && c1 > 0x8f))
            return false;
        i += len;
    }
    return true;
}


int hex_value(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : c - 'a' + 10;
}


/**
Decoding the content of one encoded word, with decoders written for this test and not the library ones.
**/
string decode_word(const string& word, char method)
{
    string out;
    if (method == 'B')
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        unsigned int acc = 0;
        int bits = 0;
        for (char c : word)
        {
            if (c == '=')
                break;
            acc = (acc << 6) | static_cast<unsigned int>(alphabet.find(c));
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                out += static_cast<char>((acc >> bits) & 0xff);
            }
        }
        return out;
    }
    for (size_t i = 0; i < word.size(); i++)
    {
        if (word[i] == '=')
        {
            out += static_cast<char>(hex_value(word[i + 1]) * 16 + hex_value(word[i + 2]));
            i += 2;
        }
        else
            out += word[i] == '_' ? ' ' : word[i];
    }
    return out;
}


/**
Taking an encoded word apart: `=?UTF-8?B?...?=`.
**/
string decode_encoded_word(const string& w)
{
    BOOST_REQUIRE(w.size() > 12);
    BOOST_REQUIRE_EQUAL(w.substr(0, 2), "=?");
    BOOST_REQUIRE_EQUAL(w.substr(w.size() - 2), "?=");
    size_t m = w.find('?', 2);
    size_t content = w.find('?', m + 1);
    return decode_word(w.substr(content + 1, w.size() - content - 3), w[m + 1]);
}


/**
Encoding the text, checking each word on its own, and returning the number of words.
**/
size_t check(const string& text, codec::codec_t method, size_t line1_policy, size_t lines_policy)
{
    q_codec qc(line1_policy, lines_policy);
    vector<string> words = qc.encode(text, "UTF-8", method);
    string joined;
    for (size_t i = 0; i < words.size(); i++)
    {
        string decoded = decode_encoded_word(words[i]);
        BOOST_CHECK_MESSAGE(valid_utf8(decoded), "word " << i << " is not whole characters, pad " << (text.find_first_not_of('x')) << ": " << words[i]);
        BOOST_CHECK_MESSAGE(words[i].size() <= (i == 0 ? line1_policy : lines_policy) + 4 + 12, "word " << i << " is too long: " << words[i]);
        joined += decoded;
    }
    BOOST_CHECK_MESSAGE(joined == text, "the words do not give the text back, pad " << (text.find_first_not_of('x')));
    return words.size();
}


/**
A text of `pad` ASCII characters and then many of the given character.
**/
string padded(size_t pad, const string& character, size_t repeat = 40)
{
    string text(pad, 'x');
    for (size_t i = 0; i < repeat; i++)
        text += character;
    return text + "x";
}


} // namespace


BOOST_AUTO_TEST_SUITE(test_q_codec_utf8)


// A word holds 48 bytes of text for Base64 and up to about 20 characters for Q at these policies, so the padding runs over more than one word size.
BOOST_AUTO_TEST_CASE(base64_words_hold_whole_characters_at_every_offset)
{
    for (const char* character : {"\xc3\xa9", "\xe2\x82\xac", "\xf0\x9f\x97\xba"})
        for (size_t pad = 0; pad <= 100; pad++)
        {
            check(padded(pad, character), codec::codec_t::BASE64, 66, 76);
            check(padded(pad, character), codec::codec_t::BASE64, 76, 76);
        }
}


BOOST_AUTO_TEST_CASE(q_words_hold_whole_characters_at_every_offset)
{
    for (const char* character : {"\xc3\xa9", "\xe2\x82\xac", "\xf0\x9f\x97\xba"})
        for (size_t pad = 0; pad <= 100; pad++)
        {
            check(padded(pad, character), codec::codec_t::QUOTED_PRINTABLE, 66, 76);
            check(padded(pad, character), codec::codec_t::QUOTED_PRINTABLE, 76, 76);
        }
}


BOOST_AUTO_TEST_CASE(mixed_text_gives_whole_characters_in_both_methods)
{
    string text;
    for (int i = 0; i < 24; i++)
        text += string(static_cast<size_t>(i % 4), 'x') + "\xc3\xa9\xe2\x82\xac\xf0\x9f\x97\xba \xc3\xa0 ";
    for (auto method : {codec::codec_t::BASE64, codec::codec_t::QUOTED_PRINTABLE})
        BOOST_CHECK(check(text, method, 66, 76) > 3);
}


BOOST_AUTO_TEST_CASE(a_word_holds_at_most_what_the_policy_allows_and_at_least_three_bytes_less)
{
    // Moving the end of a word back to a character boundary shortens it by up to three bytes, never more, and never makes it longer than the word
    // of an ASCII text of the same length.
    q_codec qc(66, 76);
    vector<string> ascii = qc.encode(string(300, 'x'), "UTF-8", codec::codec_t::BASE64);
    vector<string> words = qc.encode(padded(0, "\xf0\x9f\x97\xba", 60), "UTF-8", codec::codec_t::BASE64);
    BOOST_REQUIRE(words.size() > 3);
    for (size_t i = 0; i < 3; i++)
    {
        size_t most = decode_encoded_word(ascii.at(i)).size();
        size_t bytes = decode_encoded_word(words[i]).size();
        BOOST_CHECK_MESSAGE(bytes <= most && bytes + 3 >= most, "word " << i << " holds " << bytes << " bytes, the limit is " << most);
    }
}


BOOST_AUTO_TEST_CASE(ascii_output_is_unchanged)
{
    const string text = "The quick brown fox jumps over the lazy dog, again and again and again and again.";
    q_codec qc(66, 76);

    vector<string> b = qc.encode(text, "UTF-8", codec::codec_t::BASE64);
    vector<string> b_expected = {
        "=?UTF-8?B?VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5?=",
        "=?UTF-8?B?IGRvZywgYWdhaW4gYW5kIGFnYWluIGFuZCBhZ2FpbiBhbmQgYWdhaW4u?=",
    };
    BOOST_CHECK(b == b_expected);

    vector<string> q = qc.encode(text, "UTF-8", codec::codec_t::QUOTED_PRINTABLE);
    vector<string> q_expected = {
        "=?UTF-8?Q?The_quick_brown_fox_jumps_over_the_lazy_dog,_again_a?=",
        "=?UTF-8?Q?nd_again_and_again_and_again.?=",
    };
    BOOST_CHECK(q == q_expected);
}


BOOST_AUTO_TEST_CASE(other_charsets_are_still_split_by_bytes)
{
    // Nothing is known about the boundaries of the other charsets: the bytes are split as before.
    const string text(100, '\xe9');
    q_codec qc(66, 76);
    vector<string> words = qc.encode(text, "ISO-8859-1", codec::codec_t::BASE64);
    BOOST_REQUIRE_EQUAL(words.size(), 3u);
    BOOST_CHECK_EQUAL(decode_encoded_word(words[0]).size(), 39u);
    BOOST_CHECK_EQUAL(decode_encoded_word(words[1]).size(), 48u);
    BOOST_CHECK_EQUAL(decode_encoded_word(words[2]).size(), 13u);
}


BOOST_AUTO_TEST_CASE(the_words_decode_back_through_the_library)
{
    string text;
    for (int i = 0; i < 12; i++)
        text += string(static_cast<size_t>(i % 5), 'x') + "\xc3\xa9\xe2\x82\xac\xf0\x9f\x97\xba ";
    text += "end";
    q_codec qc(66, 76);
    for (auto method : {codec::codec_t::BASE64, codec::codec_t::QUOTED_PRINTABLE})
    {
        string joined;
        for (const string& word : qc.encode(text, "UTF-8", method))
            joined += std::get<0>(qc.check_decode(word));
        BOOST_CHECK_EQUAL(joined, text);
    }
}


BOOST_AUTO_TEST_SUITE_END()

/*
test_starttls.cpp
-----------------

Copyright (C) 2026, Tomislav Karastojkovic (http://www.alepho.com).

Distributed under the FreeBSD license, see the accompanying file LICENSE or
copy at http://www.freebsd.org/copyright/freebsd-license.html.
*/


#define BOOST_TEST_MODULE starttls_test

#include <boost/test/unit_test.hpp>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <mailio/smtp.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <thread>


using boost::asio::ip::tcp;
using namespace std::chrono_literals;


namespace
{


template<typename T, void (*Free)(T*)>
struct ssl_deleter
{
    void operator()(T* p) const { Free(p); }
};


/**
Making a self-signed certificate and its key, as PEM strings.
**/
void make_self_signed(std::string& cert_pem, std::string& key_pem)
{
    using bio_ptr = std::unique_ptr<BIO, ssl_deleter<BIO, BIO_free_all>>;
    std::unique_ptr<EVP_PKEY_CTX, ssl_deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    EVP_PKEY* raw_key = nullptr;
    BOOST_REQUIRE(EVP_PKEY_keygen_init(ctx.get()) == 1);
    BOOST_REQUIRE(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1) == 1);
    BOOST_REQUIRE(EVP_PKEY_keygen(ctx.get(), &raw_key) == 1);
    std::unique_ptr<EVP_PKEY, ssl_deleter<EVP_PKEY, EVP_PKEY_free>> key(raw_key);

    std::unique_ptr<X509, ssl_deleter<X509, X509_free>> x(X509_new());
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 3600);
    X509_set_pubkey(x.get(), key.get());
    X509_NAME* name = X509_get_subject_name(x.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(x.get(), name);
    BOOST_REQUIRE(X509_sign(x.get(), key.get(), EVP_sha256()) > 0);

    auto to_string = [](BIO* bio)
    {
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        return std::string(data, static_cast<size_t>(len));
    };
    bio_ptr cbio(BIO_new(BIO_s_mem()));
    PEM_write_bio_X509(cbio.get(), x.get());
    cert_pem = to_string(cbio.get());
    bio_ptr kbio(BIO_new(BIO_s_mem()));
    PEM_write_bio_PrivateKey(kbio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr);
    key_pem = to_string(kbio.get());
}


/**
An SMTP server which accepts one connection and offers STARTTLS. After the `220` to STARTTLS it can send more plain text in the same write.
**/
class starttls_server
{
public:

    explicit starttls_server(const std::string& injected) : injected_(injected), ctx_(boost::asio::ssl::context::tls_server),
        acceptor_(io_, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0))
    {
        std::string cert_pem;
        std::string key_pem;
        make_self_signed(cert_pem, key_pem);
        ctx_.use_certificate_chain(boost::asio::buffer(cert_pem));
        ctx_.use_private_key(boost::asio::buffer(key_pem), boost::asio::ssl::context::pem);
        thread_ = std::thread([this] { serve(); });
    }

    ~starttls_server()
    {
        boost::system::error_code ec;
        std::ignore = acceptor_.close(ec);
        if (thread_.joinable())
            thread_.join();
    }

    unsigned short port() const { return acceptor_.local_endpoint().port(); }

    /**
    The lines the server read over TLS.
    **/
    std::string read_over_tls;

private:

    void serve()
    {
        boost::system::error_code ec;
        tcp::socket sock(io_);
        acceptor_.accept(sock, ec);
        if (ec)
            return;
        boost::asio::streambuf in;
        boost::asio::write(sock, boost::asio::buffer(std::string("220 test ESMTP\r\n")), ec);
        read_line(sock, in, ec);                // EHLO
        boost::asio::write(sock, boost::asio::buffer(std::string("250-test\r\n250 STARTTLS\r\n")), ec);
        read_line(sock, in, ec);                // STARTTLS
        if (ec)
            return;
        boost::asio::write(sock, boost::asio::buffer("220 go ahead\r\n" + injected_), ec);

        boost::asio::ssl::stream<tcp::socket&> ssl(sock, ctx_);
        ssl.handshake(boost::asio::ssl::stream_base::server, ec);
        if (ec)
            return;
        boost::asio::streambuf tls_in;
        std::string line = read_line(ssl, tls_in, ec);  // EHLO over TLS
        read_over_tls += line;
        boost::asio::write(ssl, boost::asio::buffer(std::string("250 test\r\n")), ec);
        read_over_tls += read_line(ssl, tls_in, ec);    // QUIT
    }

    template<typename Stream>
    static std::string read_line(Stream& s, boost::asio::streambuf& buf, boost::system::error_code& ec)
    {
        boost::asio::read_until(s, buf, "\r\n", ec);
        if (ec)
            return "";
        std::istream is(&buf);
        std::string line;
        std::getline(is, line);
        return line + "\n";
    }

    std::string injected_;
    boost::asio::io_context io_;
    boost::asio::ssl::context ctx_;
    tcp::acceptor acceptor_;
    std::thread thread_;
};


mailio::dialog_ssl::ssl_options_t no_verify()
{
    return {boost::asio::ssl::context::sslv23, boost::asio::ssl::verify_none};
}


} // namespace


BOOST_AUTO_TEST_SUITE(test_starttls)


BOOST_AUTO_TEST_CASE(clean_starttls_works)
{
    starttls_server srv("");
    mailio::smtp conn("127.0.0.1", srv.port(), 5000ms);
    conn.ssl_options(no_verify());
    BOOST_CHECK_NO_THROW(conn.authenticate("", "", mailio::smtp::auth_method_t::NONE));
}


BOOST_AUTO_TEST_CASE(plain_text_after_starttls_is_refused)
{
    // The server answers STARTTLS and, in the same write, adds a response the client has not asked for.
    starttls_server srv("250 injected\r\n");
    mailio::smtp conn("127.0.0.1", srv.port(), 5000ms);
    conn.ssl_options(no_verify());
    BOOST_CHECK_THROW(conn.authenticate("", "", mailio::smtp::auth_method_t::NONE), mailio::dialog_error);
    BOOST_CHECK(srv.read_over_tls.empty());
}


BOOST_AUTO_TEST_SUITE_END()

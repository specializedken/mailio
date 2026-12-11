/*
test_dialog_ssl.cpp
-------------------

Copyright (C) 2026, Tomislav Karastojkovic (http://www.alepho.com).

Distributed under the FreeBSD license, see the accompanying file LICENSE or
copy at http://www.freebsd.org/copyright/freebsd-license.html.
*/


#define BOOST_TEST_MODULE dialog_ssl_test

#include <boost/test/unit_test.hpp>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <mailio/dialog.hpp>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <random>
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

using pkey_ptr = std::unique_ptr<EVP_PKEY, ssl_deleter<EVP_PKEY, EVP_PKEY_free>>;
using x509_ptr = std::unique_ptr<X509, ssl_deleter<X509, X509_free>>;
using bio_ptr = std::unique_ptr<BIO, ssl_deleter<BIO, BIO_free_all>>;


/**
A key and a certificate, as they are made by the test.
**/
struct credentials
{
    pkey_ptr key;
    x509_ptr cert;

    std::string cert_pem() const
    {
        bio_ptr bio(BIO_new(BIO_s_mem()));
        PEM_write_bio_X509(bio.get(), cert.get());
        return bio_to_string(bio.get());
    }

    std::string key_pem() const
    {
        bio_ptr bio(BIO_new(BIO_s_mem()));
        PEM_write_bio_PrivateKey(bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr);
        return bio_to_string(bio.get());
    }

private:

    static std::string bio_to_string(BIO* bio)
    {
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        return std::string(data, static_cast<size_t>(len));
    }
};


pkey_ptr make_key()
{
    std::unique_ptr<EVP_PKEY_CTX, ssl_deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    EVP_PKEY* key = nullptr;
    BOOST_REQUIRE(EVP_PKEY_keygen_init(ctx.get()) == 1);
    BOOST_REQUIRE(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1) == 1);
    BOOST_REQUIRE(EVP_PKEY_keygen(ctx.get(), &key) == 1);
    return pkey_ptr(key);
}


/**
Making a certificate.

@param cn     Common name of the subject.
@param san    Subject alternative names, as in the OpenSSL configuration, e.g. `DNS:localhost,IP:127.0.0.1`. Empty for none.
@param issuer Credentials to sign with, or null for a self-signed certificate.
@param ca     Whether the certificate is a CA.
@param valid  Validity start and end, in seconds from now.
**/
credentials make_cert(const char* cn, const std::string& san, const credentials* issuer, bool ca, long from = -3600, long to = 3600)
{
    credentials c{make_key(), x509_ptr(X509_new())};
    X509* x = c.cert.get();
    X509_set_version(x, 2);
    static long serial = 1;
    ASN1_INTEGER_set(X509_get_serialNumber(x), serial++);
    X509_gmtime_adj(X509_getm_notBefore(x), from);
    X509_gmtime_adj(X509_getm_notAfter(x), to);
    X509_set_pubkey(x, c.key.get());
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer->cert.get()) : name);

    X509V3_CTX v3;
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, issuer ? issuer->cert.get() : x, x, nullptr, nullptr, 0);
    auto add_ext = [&](int nid, const char* value)
    {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3, nid, value);
        BOOST_REQUIRE(ext != nullptr);
        X509_add_ext(x, ext, -1);
        X509_EXTENSION_free(ext);
    };
    add_ext(NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
    if (!san.empty())
        add_ext(NID_subject_alt_name, san.c_str());
    BOOST_REQUIRE(X509_sign(x, issuer ? issuer->key.get() : c.key.get(), EVP_sha256()) > 0);
    return c;
}


/**
A file removed when the object goes away.
**/
class temp_file
{
public:

    explicit temp_file(const std::string& content)
    {
        static int counter = 0;
        std::random_device rd;
        path_ = std::filesystem::temp_directory_path() / ("mailio_test_" + std::to_string(rd()) + "_" + std::to_string(counter++) + ".pem");
        std::ofstream(path_) << content;
    }

    ~temp_file()
    {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    std::string path() const { return path_.string(); }

private:

    std::filesystem::path path_;
};


/**
A TLS server which accepts one connection and does the handshake, on a port the system chooses.
**/
class tls_server
{
public:

    explicit tls_server(const credentials& cred) : ctx_(boost::asio::ssl::context::tls_server), acceptor_(io_, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0))
    {
        ctx_.use_certificate_chain(boost::asio::buffer(cred.cert_pem()));
        ctx_.use_private_key(boost::asio::buffer(cred.key_pem()), boost::asio::ssl::context::pem);
        thread_ = std::thread([this] { serve(); });
    }

    ~tls_server()
    {
        // A client that gives up before the handshake leaves the server waiting: its connection is shut down so that the thread can end.
        {
            std::lock_guard<std::mutex> lock(mutex_);
            boost::system::error_code ec;
            if (sock_)
                std::ignore = sock_->shutdown(tcp::socket::shutdown_both, ec);
        }
        boost::system::error_code ec;
        std::ignore = acceptor_.close(ec);
        if (thread_.joinable())
            thread_.join();
    }

    unsigned short port() const { return acceptor_.local_endpoint().port(); }

    /**
    Waiting until the server is done with the connection.
    **/
    void finish()
    {
        if (thread_.joinable())
            thread_.join();
    }

    bool handshake_ok{false};
    std::string server_name;
    int version{0};

private:

    void serve()
    {
        boost::system::error_code ec;
        tcp::socket sock(io_);
        acceptor_.accept(sock, ec);
        if (ec)
            return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            sock_ = &sock;
        }
        struct reset_sock
        {
            tls_server& s;
            ~reset_sock()
            {
                std::lock_guard<std::mutex> lock(s.mutex_);
                s.sock_ = nullptr;
            }
        } reset{*this};
        boost::asio::ssl::stream<tcp::socket&> ssl(sock, ctx_);
        ssl.handshake(boost::asio::ssl::stream_base::server, ec);
        if (ec)
            return;
        handshake_ok = true;
        const char* sni = SSL_get_servername(ssl.native_handle(), TLSEXT_NAMETYPE_host_name);
        server_name = sni ? sni : "";
        version = SSL_version(ssl.native_handle());
    }

    boost::asio::io_context io_;
    boost::asio::ssl::context ctx_;
    tcp::acceptor acceptor_;
    std::mutex mutex_;
    tcp::socket* sock_{nullptr};
    std::thread thread_;
};


mailio::dialog_ssl::ssl_options_t verify_options(const std::string& ca_file)
{
    return {boost::asio::ssl::context::sslv23, boost::asio::ssl::verify_peer, ca_file};
}


std::shared_ptr<mailio::dialog> connect_to(const std::string& host, unsigned short port)
{
    auto dlg = std::make_shared<mailio::dialog>(host, port, 5000ms);
    dlg->connect();
    return dlg;
}


} // namespace


BOOST_AUTO_TEST_SUITE(test_dialog_ssl_verify)


BOOST_AUTO_TEST_CASE(good_certificate_by_name)
{
    auto ca = make_cert("test ca", "", nullptr, true);
    auto leaf = make_cert("server", "DNS:localhost", &ca, false);
    temp_file ca_file(ca.cert_pem());
    tls_server srv(leaf);
    auto dlg = connect_to("localhost", srv.port());
    BOOST_CHECK_NO_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options(ca_file.path())));
    srv.finish();
    BOOST_CHECK(srv.handshake_ok);
    // The server name indication carries the hostname.
    BOOST_CHECK_EQUAL(srv.server_name, "localhost");
}


BOOST_AUTO_TEST_CASE(good_certificate_by_ip_address)
{
    auto ca = make_cert("test ca", "", nullptr, true);
    auto leaf = make_cert("server", "IP:127.0.0.1", &ca, false);
    temp_file ca_file(ca.cert_pem());
    tls_server srv(leaf);
    auto dlg = connect_to("127.0.0.1", srv.port());
    BOOST_CHECK_NO_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options(ca_file.path())));
    srv.finish();
    BOOST_CHECK(srv.handshake_ok);
    // No server name indication for an IP address literal.
    BOOST_CHECK_EQUAL(srv.server_name, "");
}


BOOST_AUTO_TEST_CASE(wrong_name_is_refused)
{
    auto ca = make_cert("test ca", "", nullptr, true);
    auto leaf = make_cert("server", "DNS:other.example", &ca, false);
    temp_file ca_file(ca.cert_pem());
    tls_server srv(leaf);
    auto dlg = connect_to("localhost", srv.port());
    BOOST_CHECK_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options(ca_file.path())), mailio::dialog_error);
    srv.finish();
    BOOST_CHECK(!srv.handshake_ok);
}


BOOST_AUTO_TEST_CASE(wrong_ip_address_is_refused)
{
    auto ca = make_cert("test ca", "", nullptr, true);
    auto leaf = make_cert("server", "IP:10.1.2.3", &ca, false);
    temp_file ca_file(ca.cert_pem());
    tls_server srv(leaf);
    auto dlg = connect_to("127.0.0.1", srv.port());
    BOOST_CHECK_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options(ca_file.path())), mailio::dialog_error);
}


BOOST_AUTO_TEST_CASE(self_signed_is_refused)
{
    auto self_signed = make_cert("localhost", "DNS:localhost", nullptr, false);
    auto ca = make_cert("test ca", "", nullptr, true);
    temp_file ca_file(ca.cert_pem());
    tls_server srv(self_signed);
    auto dlg = connect_to("localhost", srv.port());
    BOOST_CHECK_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options(ca_file.path())), mailio::dialog_error);
}


BOOST_AUTO_TEST_CASE(unknown_authority_is_refused_with_default_paths)
{
    // An empty `ca_file` means the default verify paths, which do not contain the test authority.
    auto ca = make_cert("test ca", "", nullptr, true);
    auto leaf = make_cert("server", "DNS:localhost", &ca, false);
    tls_server srv(leaf);
    auto dlg = connect_to("localhost", srv.port());
    BOOST_CHECK_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options("")), mailio::dialog_error);
}


BOOST_AUTO_TEST_CASE(expired_is_refused)
{
    auto ca = make_cert("test ca", "", nullptr, true);
    auto leaf = make_cert("server", "DNS:localhost", &ca, false, -7200, -3600);
    temp_file ca_file(ca.cert_pem());
    tls_server srv(leaf);
    auto dlg = connect_to("localhost", srv.port());
    BOOST_CHECK_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options(ca_file.path())), mailio::dialog_error);
}


BOOST_AUTO_TEST_CASE(missing_ca_file_is_an_error)
{
    auto ca = make_cert("test ca", "", nullptr, true);
    auto leaf = make_cert("server", "DNS:localhost", &ca, false);
    tls_server srv(leaf);
    auto dlg = connect_to("localhost", srv.port());
    BOOST_CHECK_THROW(mailio::dialog_ssl::to_ssl(dlg, verify_options("/nonexistent/mailio-ca.pem")), mailio::dialog_error);
}


BOOST_AUTO_TEST_CASE(verify_none_is_unchanged)
{
    // The wrong name and an unknown authority pass, as before; no server name indication is sent.
    auto self_signed = make_cert("nobody", "DNS:other.example", nullptr, false);
    tls_server srv(self_signed);
    auto dlg = connect_to("localhost", srv.port());
    mailio::dialog_ssl::ssl_options_t options{boost::asio::ssl::context::sslv23, boost::asio::ssl::verify_none};
    BOOST_CHECK_NO_THROW(mailio::dialog_ssl::to_ssl(dlg, options));
    srv.finish();
    BOOST_CHECK(srv.handshake_ok);
    BOOST_CHECK_EQUAL(srv.server_name, "");
}


BOOST_AUTO_TEST_CASE(context_options_apply)
{
    // Without TLS 1.3 the handshake falls back to TLS 1.2: the options reach the connection.
    auto self_signed = make_cert("nobody", "DNS:localhost", nullptr, false);
    tls_server srv(self_signed);
    auto dlg = connect_to("localhost", srv.port());
    mailio::dialog_ssl::ssl_options_t options{boost::asio::ssl::context::sslv23, boost::asio::ssl::verify_none, "",
        boost::asio::ssl::context::no_tlsv1_3};
    BOOST_CHECK_NO_THROW(mailio::dialog_ssl::to_ssl(dlg, options));
    srv.finish();
    BOOST_CHECK_EQUAL(srv.version, TLS1_2_VERSION);
}


BOOST_AUTO_TEST_SUITE_END()

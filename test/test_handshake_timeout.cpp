/*
test_handshake_timeout.cpp
--------------------------

Copyright (C) 2026, Tomislav Karastojkovic (http://www.alepho.com).

Distributed under the FreeBSD license, see the accompanying file LICENSE or
copy at http://www.freebsd.org/copyright/freebsd-license.html.
*/


#define BOOST_TEST_MODULE handshake_timeout_test

#include <boost/test/unit_test.hpp>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <mailio/dialog.hpp>

#include <chrono>
#include <mutex>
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
A server which accepts one connection and then, depending on the mode, does the TLS handshake, never answers, or answers with something
which is not TLS and closes.
**/
class tls_server
{
public:

    enum class mode { handshake, stall, garbage };

    explicit tls_server(mode m) : mode_(m), ctx_(boost::asio::ssl::context::tls_server),
        acceptor_(io_, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0))
    {
        std::string cert_pem;
        std::string key_pem;
        make_self_signed(cert_pem, key_pem);
        ctx_.use_certificate_chain(boost::asio::buffer(cert_pem));
        ctx_.use_private_key(boost::asio::buffer(key_pem), boost::asio::ssl::context::pem);
        thread_ = std::thread([this] { serve(); });
    }

    ~tls_server()
    {
        // The stalling server waits for the client to give up, the closed acceptor and socket end it.
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stop_ = true;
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

private:

    void serve()
    {
        boost::system::error_code ec;
        auto sock = std::make_unique<tcp::socket>(io_);
        acceptor_.accept(*sock, ec);
        if (ec)
            return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stop_)
                return;
            sock_ = std::move(sock);
        }
        if (mode_ == mode::handshake)
        {
            boost::asio::ssl::stream<tcp::socket&> ssl(*sock_, ctx_);
            ssl.handshake(boost::asio::ssl::stream_base::server, ec);
        }
        else if (mode_ == mode::garbage)
        {
            boost::asio::write(*sock_, boost::asio::buffer(std::string("220 this is not TLS\r\n")), ec);
            std::ignore = sock_->shutdown(tcp::socket::shutdown_both, ec);
        }
        else
        {
            // Reading until the client closes the connection or the test ends: the ClientHello is read and never answered.
            char buf[4096];
            while (!ec)
                sock_->read_some(boost::asio::buffer(buf), ec);
        }
    }

    mode mode_;
    boost::asio::io_context io_;
    boost::asio::ssl::context ctx_;
    tcp::acceptor acceptor_;
    std::mutex mutex_;
    bool stop_{false};
    std::unique_ptr<tcp::socket> sock_;
    std::thread thread_;
};


mailio::dialog_ssl::ssl_options_t no_verify()
{
    return {boost::asio::ssl::context::sslv23, boost::asio::ssl::verify_none};
}


/**
Connecting a plain dialog and switching it to TLS, as STARTTLS does.
**/
std::shared_ptr<mailio::dialog_ssl> switch_to_tls(unsigned short port, std::chrono::milliseconds timeout)
{
    auto dlg = std::make_shared<mailio::dialog>("127.0.0.1", port, timeout);
    dlg->connect();
    return mailio::dialog_ssl::to_ssl(dlg, no_verify());
}


} // namespace


BOOST_AUTO_TEST_SUITE(test_handshake_timeout)


BOOST_AUTO_TEST_CASE(stalled_handshake_times_out)
{
    tls_server srv(tls_server::mode::stall);
    auto start = std::chrono::steady_clock::now();
    try
    {
        switch_to_tls(srv.port(), 500ms);
        BOOST_FAIL("the handshake of a server which never answers has to fail");
    }
    catch (const mailio::dialog_error& exc)
    {
        BOOST_CHECK_EQUAL(std::string(exc.what()), "Switching to SSL timed out.");
    }
    auto elapsed = std::chrono::steady_clock::now() - start;
    BOOST_CHECK(elapsed >= 400ms);
    BOOST_CHECK(elapsed < 500ms + 1s);
}


BOOST_AUTO_TEST_CASE(handshake_with_timeout_works)
{
    tls_server srv(tls_server::mode::handshake);
    BOOST_CHECK_NO_THROW(switch_to_tls(srv.port(), 5000ms));
}


BOOST_AUTO_TEST_CASE(handshake_without_timeout_works)
{
    tls_server srv(tls_server::mode::handshake);
    BOOST_CHECK_NO_THROW(switch_to_tls(srv.port(), 0ms));
}


BOOST_AUTO_TEST_CASE(failed_handshake_is_an_error_with_and_without_timeout)
{
    for (auto timeout : {5000ms, 0ms})
    {
        tls_server srv(tls_server::mode::garbage);
        try
        {
            switch_to_tls(srv.port(), timeout);
            BOOST_FAIL("a server which does not speak TLS has to fail");
        }
        catch (const mailio::dialog_error& exc)
        {
            BOOST_CHECK_EQUAL(std::string(exc.what()), "Switching to SSL failed.");
        }
    }
}


BOOST_AUTO_TEST_CASE(connection_is_usable_after_handshake_with_timeout)
{
    tls_server srv(tls_server::mode::handshake);
    auto dlg = switch_to_tls(srv.port(), 5000ms);
    // The server closes the connection after the handshake: reading fails with an error, not by hanging.
    BOOST_CHECK_THROW(dlg->receive(), mailio::dialog_error);
}


BOOST_AUTO_TEST_SUITE_END()

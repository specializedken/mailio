/*
test_smtp_error.cpp
-------------------

Copyright (C) 2026, Tomislav Karastojkovic (http://www.alepho.com).

Distributed under the FreeBSD license, see the accompanying file LICENSE or
copy at http://www.freebsd.org/copyright/freebsd-license.html.
*/


#define BOOST_TEST_MODULE smtp_error_test

#include <boost/test/unit_test.hpp>
#include <boost/asio.hpp>
#include <mailio/message.hpp>
#include <mailio/smtp.hpp>

#include <chrono>
#include <map>
#include <optional>
#include <string>
#include <thread>


using boost::asio::ip::tcp;
using namespace std::chrono_literals;


namespace
{


/**
An SMTP server which accepts one connection and answers the commands with the given replies. The commands which are not in the map get a `250`.
**/
class scripted_server
{
public:

    explicit scripted_server(std::map<std::string, std::string> replies) : replies_(std::move(replies)),
        acceptor_(io_, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0))
    {
        thread_ = std::thread([this] { serve(); });
    }

    ~scripted_server()
    {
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
        tcp::socket sock(io_);
        acceptor_.accept(sock, ec);
        if (ec)
            return;
        boost::asio::streambuf in;
        write(sock, replies_.count("") ? replies_[""] : "220 test ESMTP\r\n");
        bool in_data = false;
        while (!ec)
        {
            boost::asio::read_until(sock, in, "\r\n", ec);
            if (ec)
                return;
            std::istream is(&in);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (in_data)
            {
                if (line != ".")
                    continue;
                in_data = false;
                write(sock, reply_to("."));
                continue;
            }
            std::string cmd = line.substr(0, line.find_first_of(" :"));
            if (cmd == "QUIT")
                return;
            write(sock, reply_to(cmd));
            in_data = (cmd == "DATA" && reply_to(cmd).compare(0, 3, "354") == 0);
        }
    }

    std::string reply_to(const std::string& cmd)
    {
        auto it = replies_.find(cmd);
        if (it != replies_.end())
            return it->second;
        return cmd == "DATA" ? "354 go on\r\n" : "250 ok\r\n";
    }

    void write(tcp::socket& sock, const std::string& s)
    {
        boost::system::error_code ec;
        boost::asio::write(sock, boost::asio::buffer(s), ec);
    }

    std::map<std::string, std::string> replies_;
    boost::asio::io_context io_;
    tcp::acceptor acceptor_;
    std::thread thread_;
};


mailio::message make_message()
{
    mailio::message msg;
    msg.from(mailio::mail_address("Sender", "sender@example.com"));
    msg.add_recipient(mailio::mail_address("Recipient", "recipient@example.com"));
    msg.subject("test");
    msg.content("test");
    return msg;
}


/**
Submitting a message to a server with the given replies.

@return The reply code of the smtp_error the submission threw, or -1 if it did not throw.
**/
int submit_code(std::map<std::string, std::string> replies, bool* thrown = nullptr)
{
    scripted_server srv(std::move(replies));
    mailio::smtp conn("127.0.0.1", srv.port(), 5000ms);
    conn.source_hostname("client.example.com");
    // A plain text connection: neither STARTTLS nor TLS.
    conn.start_tls(false);
    conn.ssl_options(std::nullopt);
    try
    {
        conn.authenticate("", "", mailio::smtp::auth_method_t::NONE);
        conn.submit(make_message());
    }
    catch (const mailio::smtp_error& exc)
    {
        if (thrown)
            *thrown = true;
        return exc.code();
    }
    if (thrown)
        *thrown = false;
    return -1;
}


} // namespace


BOOST_AUTO_TEST_SUITE(test_smtp_error)


BOOST_AUTO_TEST_CASE(code_of_a_default_constructed_error_is_zero)
{
    BOOST_CHECK_EQUAL(mailio::smtp_error("message", "details").code(), 0);
    BOOST_CHECK_EQUAL(mailio::smtp_error(std::string("message"), "details").code(), 0);
    BOOST_CHECK_EQUAL(mailio::smtp_error("message", "details", 451).code(), 451);
    BOOST_CHECK_EQUAL(mailio::smtp_error(std::string("message"), "details", 550).code(), 550);
}


BOOST_AUTO_TEST_CASE(code_is_kept_when_copied_and_thrown_as_dialog_error)
{
    try
    {
        throw mailio::smtp_error("message", "details", 552);
    }
    catch (const mailio::dialog_error& exc)
    {
        auto copy = dynamic_cast<const mailio::smtp_error&>(exc);
        BOOST_CHECK_EQUAL(copy.code(), 552);
        BOOST_CHECK_EQUAL(copy.details(), "details");
    }
}


BOOST_AUTO_TEST_CASE(recipient_rejection_carries_550)
{
    bool thrown = false;
    BOOST_CHECK_EQUAL(submit_code({{"RCPT", "550 5.1.1 no such user\r\n"}}, &thrown), 550);
    BOOST_CHECK(thrown);
}


BOOST_AUTO_TEST_CASE(data_rejection_carries_451)
{
    bool thrown = false;
    BOOST_CHECK_EQUAL(submit_code({{"DATA", "451 4.3.0 try again later\r\n"}}, &thrown), 451);
    BOOST_CHECK(thrown);
}


BOOST_AUTO_TEST_CASE(sender_and_message_rejections_carry_their_codes)
{
    BOOST_CHECK_EQUAL(submit_code({{"MAIL", "553 5.1.8 sender refused\r\n"}}), 553);
    BOOST_CHECK_EQUAL(submit_code({{".", "552 5.3.4 too big\r\n"}}), 552);
}


BOOST_AUTO_TEST_CASE(connection_rejection_carries_its_code)
{
    BOOST_CHECK_EQUAL(submit_code({{"", "554 no service\r\n"}}), 554);
}


BOOST_AUTO_TEST_CASE(unparsable_reply_has_no_code)
{
    bool thrown = false;
    BOOST_CHECK_EQUAL(submit_code({{"RCPT", "what\r\n"}}, &thrown), 0);
    BOOST_CHECK(thrown);
}


BOOST_AUTO_TEST_CASE(accepted_message_does_not_throw)
{
    bool thrown = true;
    BOOST_CHECK_EQUAL(submit_code({}, &thrown), -1);
    BOOST_CHECK(!thrown);
}


BOOST_AUTO_TEST_SUITE_END()

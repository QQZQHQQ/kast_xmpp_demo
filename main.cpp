#include "ballot.hpp"
#include <QCoreApplication>
#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QUuid>
#include <QXmppClient.h>
#include <QXmppConfiguration.h>
#include <QXmppMessage.h>
#include <QXmppError.h>
#include <unistd.h>
#include <stdexcept>

using namespace kast;

// 移除资源标识，获取账号地址
// Remove the resource component and return the bare JID
static QString bare(const QString &jid)
{
    return jid.section('/', 0, 0);
}

// 将 JSON 对象转换为 XMPP 消息并发送
// Convert a JSON object into an XMPP message and send it
static void send(QXmppClient &client, const QString &to, QJsonObject object)
{
    object["protocol"] = "kast-demo-v1";

    qInfo().noquote() << "SEND:" << to << object.value("type").toString();

    client.sendMessage(to, QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact)));
}

// 输出程序的使用方法
// Print the command-line usage
static void usage()
{
    qInfo().noquote() << "kast_xmpp_demo --self-test\n"
                        "kast_xmpp_demo collect YOUR_JID VOTER_JID [VOTER_JID ...]\n"
                        "kast_xmpp_demo vote YOUR_JID COLLECTOR_JID 0|1 [--exercise]";
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);

    // 获取命令行参数
    // Get command-line arguments
    const auto args = app.arguments();

    try {
        // 本地自动测试模式
        // Local self-test mode
        if (args.size() == 2 && args[1] == "--self-test") {
            return selfTest() ? 0 : 1;
        }

        // 判断当前程序的运行角色
        // Determine whether this instance is a collector or voter
        const bool collector = args.size() >= 4 && args[1] == "collect";
        const bool voter = (args.size() == 5 || args.size() == 6) && args[1] == "vote";

        if (!collector && !voter) {
            usage();
            return 1;
        }

        // 正常投票只允许输入 0 或 1
        // Normal voting accepts only 0 or 1
        if (voter && (args[4] != "0" && args[4] != "1")) {
            usage();
            return 1;
        }

        // 检查异常测试参数
        // Validate the exercise-mode argument
        if (voter && args.size() == 6 && args[5] != "--exercise") {
            usage();
            return 1;
        }

        // 获取本地账号、通信对象和投票选择
        // Extract the local JID, peer JID and voting choice
        const auto jid = bare(args[2]);
        const auto peer = bare(args[3]);

        const uint64_t choice = voter ? args[4].toULongLong() : 0;
        const bool exercise = voter && args.size() == 6;

        // 保存具有投票资格的账号
        // Store eligible voter accounts
        QSet<QString> eligible;

        if (collector) {
            for (int i = 3; i < args.size(); ++i) {
                const auto voterJid = bare(args[i]);

                if (!voterJid.contains('@') || voterJid == jid) {
                    throw std::invalid_argument("Use a different, valid voter JID");
                }

                eligible.insert(voterJid);
            }
        }

        // 检查账号地址是否合法
        // Validate account addresses
        if (!jid.contains('@') || !peer.contains('@') || jid == peer) {
            throw std::invalid_argument("Invalid or identical JIDs");
        }

        // 收集者持有本次演示选举的密钥对
        // The collector holds the temporary demo election key pair
        std::unique_ptr<ElGamalKeyPair> pair;

        // 选举上下文
        // Election context
        std::unique_ptr<ElementModQ> context;

        // 累加后的加密选票
        // Accumulated encrypted tally
        std::unique_ptr<ElGamalCiphertext> tally;

        // 记录已经成功投票的账号
        // Track accounts that have successfully voted
        QSet<QString> received;

        // 记录已经接收的密文指纹，防止重放
        // Track ciphertext fingerprints to reject replays
        QSet<QString> seenCiphertexts;

        if (collector) {
            pair = newKeyPair();
            context = nonzeroRandom();
        }

        // 为当前投票请求生成唯一标识
        // Generate a unique identifier for this voting request
        const auto requestId = QUuid::createUuid().toString(QUuid::WithoutBraces);

        QString election;
        bool ballotSent = false;

        // 创建 XMPP 客户端及其配置对象
        // Create the XMPP client and configuration objects
        QXmppClient client;
        QXmppConfiguration config;

        config.setJid(jid);
        config.setResource("kast-demo");
        config.setStreamSecurityMode(QXmppConfiguration::TLSRequired);

        // 优先从环境变量读取密码
        // Read the password from the environment first
        auto password = qEnvironmentVariable("KAST_XMPP_PASSWORD");

        // 未设置环境变量时，在终端中输入密码
        // Prompt for the password if the variable is missing
        if (password.isEmpty()) {
            const char *input = getpass("XMPP password: ");

            if (input) {
                password = QString::fromUtf8(input);
            }
        }

        if (password.isEmpty()) {
            throw std::invalid_argument("Missing XMPP password");
        }

        config.setPassword(password);

        // =====================================================
        // 连接状态与错误处理
        // Connection status and error handling
        // =====================================================

        QObject::connect(&client, &QXmppClient::stateChanged, &app, [](QXmppClient::State state) {
            qInfo() << "Connection state:" << static_cast<int>(state);
        });

        QObject::connect(&client, &QXmppClient::errorOccurred, &app, [](const QXmppError &error) {
            qWarning() << "Connection error:" << error.description;
        });

        QObject::connect(&client, &QXmppClient::disconnected, &app, []() {
            qWarning() << "Disconnected";
        });

        // =====================================================
        // 登录成功后的处理
        // Handle successful login
        // =====================================================

        QObject::connect(&client, &QXmppClient::connected, &app, [&]() {
            qInfo().noquote() << "Connected:" << jid;

            if (collector) {
                // 收集者等待具有投票资格的账号发起请求
                // The collector waits for requests from eligible voters
                qInfo() << "Waiting for" << eligible.size() << "voter(s)";
            } else if (!ballotSent) {
                // 投票者首次使用 Bare JID 请求选举信息
                // The voter initially requests election data using the bare JID
                send(client, peer, {{"type", "request"}, {"request", requestId}});
            }
        });

        // =====================================================
        // 接收 XMPP 消息
        // Receive XMPP messages
        // =====================================================

        QObject::connect(&client, &QXmppClient::messageReceived, &app, [&](const QXmppMessage &message) {
            // Full JID 用于回复特定客户端会话
            // Use the full JID to reply to a specific client session
            const auto fullFrom = message.from();

            // Bare JID 用于资格检查和身份识别
            // Use the bare JID for eligibility and identity checks
            const auto from = bare(fullFrom);

            qInfo().noquote() << "RECEIVE:" << fullFrom;

            // 处理 XMPP 消息投递错误
            // Handle XMPP message-delivery errors
            if (message.type() == QXmppMessage::Error) {
                const auto error = message.error();

                qWarning() << "ERROR CONDITION:" << static_cast<int>(error.condition());
                qWarning() << "ERROR TEXT:" << error.text();

                return;
            }

            // 忽略未授权账号发送的消息
            // Ignore messages from unauthorized accounts
            if (collector ? !eligible.contains(from) : from != peer) {
                qWarning().noquote() << "Ignored unauthorized sender:" << from;
                return;
            }

            const auto body = message.body();

            // 限制消息长度
            // Limit the message size
            if (body.size() > 20000) {
                qWarning() << "Message too large";
                return;
            }

            // 将消息正文解析为 JSON
            // Parse the message body as JSON
            QJsonParseError error;
            const auto document = QJsonDocument::fromJson(body.toUtf8(), &error);

            if (error.error != QJsonParseError::NoError || !document.isObject()) {
                return;
            }

            const auto object = document.object();

            // 检查协议标识
            // Check the protocol identifier
            if (object.value("protocol").toString() != "kast-demo-v1") {
                return;
            }

            const auto type = object.value("type").toString();

            qInfo().noquote() << "MESSAGE TYPE:" << type;

            try {
                // =============================================
                // Collector：接收选举信息请求
                // Collector: receive election information request
                // =============================================

                if (collector && type == "request") {
                    // 返回公钥、选举上下文及请求标识
                    // Return the public key, context and request identifier
                    QJsonObject offer{
                        {"type", "offer"},
                        {"request", object.value("request")},
                        {"election", hex(*context)},
                        {"key", hex(*pair->getPublicKey())}
                    };

                    // 使用 Full JID 回复请求者的具体会话
                    // Reply directly to the requesting client session
                    send(client, fullFrom, offer);
                }

                // =============================================
                // Voter：接收选举信息并生成选票
                // Voter: receive election data and create a ballot
                // =============================================

                else if (voter && type == "offer" && !ballotSent) {
                    // 忽略不属于当前请求的回复
                    // Ignore offers that do not match the current request
                    if (object.value("request").toString() != requestId) {
                        qWarning() << "Ignored mismatched request";
                        return;
                    }

                    // 从 JSON 中恢复公钥与选举上下文
                    // Deserialize the public key and election context
                    auto key = readP(object, "key");
                    auto hash = readQ(object, "election");

                    election = hex(*hash);

                    // 加密投票并生成零知识证明
                    // Encrypt the vote and generate its zero-knowledge proof
                    auto ballot = makeBallot(choice, *key, *hash);

                    // 构造正常选票消息
                    // Construct a valid ballot message
                    const QJsonObject packet{
                        {"type", "ballot"},
                        {"election", election},
                        {"ballot", ballot}
                    };

                    // =========================================
                    // 异常测试：构造非法选票
                    // Negative test: construct an invalid ballot
                    // =========================================

                    if (exercise) {
                        // 加密非法投票值 2
                        // Encrypt the invalid voting value 2
                        auto invalid = elgamalEncrypt(2, *nonzeroRandom(), *key);

                        // 替换密文，但保留原来的证明
                        // Replace the ciphertext while retaining the old proof
                        ballot["pad"] = hex(*invalid->getPad());
                        ballot["data"] = hex(*invalid->getData());

                        qInfo() << "Sending invalid ballot";

                        send(client, fullFrom, {{"type", "ballot"}, {"election", election}, {"ballot", ballot}});
                    }

                    // 向 Collector 的具体会话发送正常选票
                    // Send the valid ballot to the collector's session
                    send(client, fullFrom, packet);

                    // 异常测试：重复发送同一张合法选票
                    // Negative test: replay the same valid ballot
                    if (exercise) {
                        qInfo() << "Sending duplicate ballot";

                        send(client, fullFrom, packet);
                    }

                    ballotSent = true;

                    qInfo() << "Encrypted ballot and proof sent; waiting for receipt";
                }

                // =============================================
                // Collector：接收和验证选票
                // Collector: receive and verify ballots
                // =============================================

                else if (collector && type == "ballot") {
                    const auto id = hex(*context);

                    // 向投票者返回处理结果
                    // Send the ballot-processing result to the voter
                    auto receipt = [&](const QString &status) {
                        send(client, fullFrom, {{"type", "receipt"}, {"election", id}, {"status", status}});

                        qInfo().noquote() << status << from;
                    };

                    // 检查选票是否属于当前选举
                    // Check whether the ballot belongs to this election
                    if (object.value("election").toString() != id) {
                        receipt("REJECT_WRONG_ELECTION");
                        return;
                    }

                    // 检查账号是否已经成功投票
                    // Check whether the account has already voted
                    if (received.contains(from)) {
                        receipt("REJECT_DUPLICATE");
                        return;
                    }

                    std::unique_ptr<ElGamalCiphertext> cipher;

                    try {
                        // 验证密文与零知识证明
                        // Verify the ciphertext and zero-knowledge proof
                        cipher = verifyBallot(object.value("ballot").toObject(), *pair->getPublicKey(), *context);
                    } catch (const std::exception &) {
                        receipt("REJECT_INVALID_PROOF_OR_PAYLOAD");
                        return;
                    }

                    // 生成密文指纹，用于检测重放
                    // Create a ciphertext fingerprint for replay detection
                    const auto fingerprint = hex(*cipher->getPad()) + ":" + hex(*cipher->getData());

                    if (seenCiphertexts.contains(fingerprint)) {
                        receipt("REJECT_REPLAY");
                        return;
                    }

                    // =========================================
                    // 同态计票：只累加通过验证的密文
                    // Homomorphic tally: accumulate verified ciphertexts
                    // =========================================

                    tally = tally ? tally->elgamalAdd(*cipher) : std::move(cipher);

                    // 记录已经接受的账号和密文
                    // Record the accepted voter and ciphertext
                    received.insert(from);
                    seenCiphertexts.insert(fingerprint);

                    receipt("ACCEPTED");

                    qInfo() << "Accepted" << received.size() << "/" << eligible.size();

                    // 所有具有投票资格的账号完成投票后进行计票
                    // Decrypt the tally after all eligible voters have voted
                    if (received.size() == eligible.size()) {
                        const auto total = tally->decrypt(*pair->getSecretKey(), *pair->getPublicKey());

                        qInfo().noquote() << "FINAL TALLY: YES =" << qulonglong(total)
                                          << ", NO =" << qulonglong(eligible.size() - total);
                    }
                }

                // =============================================
                // Voter：接收选票处理结果
                // Voter: receive ballot-processing results
                // =============================================

                else if (voter && type == "receipt" && object.value("election").toString() == election) {
                    qInfo().noquote() << "Collector receipt:" << object.value("status").toString();
                }

            } catch (const std::exception &e) {
                // 处理协议执行过程中出现的异常
                // Handle exceptions during protocol processing
                qWarning() << "Protocol operation failed:" << e.what();
            }
        });

        // 连接 XMPP 服务器
        // Connect to the XMPP server
        qInfo().noquote() << "Connecting:" << jid;

        client.connectToServer(config);

        // 启动 Qt 事件循环
        // Start the Qt event loop
        return app.exec();

    } catch (const std::exception &e) {
        qCritical() << e.what();
        return 1;
    }
}
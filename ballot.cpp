#include "ballot.hpp"
#include <QDebug>
#include <QJsonDocument>
#include <QRegularExpression>
#include <stdexcept>

namespace kast
{
    // ============================================================================
    // 数据转换 / Data conversion
    // ============================================================================

    // 将模 P 元素转换为 QString 类型的十六进制字符串。
    // Convert a modulo-P element to a hexadecimal QString.
    QString hex(const ElementModP& element)
    {
        return QString::fromStdString(element.toHex());
    }

    // 将模 Q 元素转换为 QString 类型的十六进制字符串。
    // Convert a modulo-Q element to a hexadecimal QString.
    QString hex(const ElementModQ& element)
    {
        return QString::fromStdString(element.toHex());
    }

    // 检查 JSON 字段是否存在、是否超长以及是否为合法十六进制字符串。
    // Reject missing fields, oversized input and non-hexadecimal data.
    static std::string checkedHex(const QJsonObject& object, const QString& field, int maxDigits)
    {
        // 正则表达式要求整个字符串仅包含十六进制字符，且不能为空。
        // Require a non-empty string containing only hexadecimal characters.
        static const QRegularExpression pattern("\\A[0-9a-fA-F]+\\z");

        const auto value = object.value(field).toString();

        if (value.size() > maxDigits || !pattern.match(value).hasMatch())
        {
            throw std::invalid_argument("Invalid hex field: " + field.toStdString());
        }

        return value.toStdString();
    }

    // 将十六进制字符串转换回模 P 元素。
    // Convert a hexadecimal string back to a modulo-P element.
    std::unique_ptr<ElementModP> readP(const QJsonObject& object, const QString& field)
    {
        // 4096 位整数最多需要 1024 个十六进制字符。
        // A 4096-bit integer requires at most 1024 hexadecimal digits.
        return ElementModP::fromHex(checkedHex(object, field, 1024));
    }

    // 将十六进制字符串转换回模 Q 元素。
    // Convert a hexadecimal string back to a modulo-Q element.
    std::unique_ptr<ElementModQ> readQ(const QJsonObject& object, const QString& field)
    {
        // 256 位整数最多需要 64 个十六进制字符。
        // A 256-bit integer requires at most 64 hexadecimal digits.
        return ElementModQ::fromHex(checkedHex(object, field, 64));
    }


    // ============================================================================
    // 随机数与密钥生成 / Random number and key generation
    // ============================================================================

    // 生成非零随机数，可用于加密 nonce 和 Demo 选举上下文。
    // Generate a non-zero random value for encryption nonces and demo contexts.
    std::unique_ptr<ElementModQ> nonzeroRandom()
    {
        auto value = rand_q();

        // ElGamal 加密不允许使用零作为 nonce。
        // ElGamal encryption requires a non-zero nonce.
        while (*value == ZERO_MOD_Q())
        {
            value = rand_q();
        }

        return value;
    }

    // 生成 ElGamal 密钥对。
    // Generate an ElGamal key pair.
    std::unique_ptr<ElGamalKeyPair> newKeyPair()
    {
        auto secret = nonzeroRandom();

        // ElectionGuard 要求私钥位于 [2, Q) 范围内。
        // ElectionGuard requires the secret key to be in the range [2, Q).
        while (*secret < TWO_MOD_Q())
        {
            secret = nonzeroRandom();
        }

        // 根据私钥 x 计算公钥 K = g^x mod p。
        // Derive the public key K = g^x mod p from the secret key x.
        // false 表示不将该公钥标记为固定底数。
        // false means the public key is not marked as a fixed base.
        return ElGamalKeyPair::fromSecret(*secret, false);
    }


    // ============================================================================
    // 选票加密 / Ballot encryption
    // ============================================================================

    // vote: 投票结果 / Vote selection (0 or 1).
    // key: 选举公钥 / Election public key.
    // context: Demo 选举上下文 / Demo election context.
    QJsonObject makeBallot(uint64_t vote, const ElementModP& key, const ElementModQ& context)
    {
        // 本 Demo 仅允许二元投票。
        // This demo supports binary voting only.
        if (vote > 1)
        {
            throw std::invalid_argument("Vote must be 0 or 1");
        }

        // 为本次选票生成独立的随机 nonce。
        // Generate a fresh random nonce for this ballot.
        auto nonce = nonzeroRandom();

        // 使用选举公钥加密选票，得到 ElGamal 密文。
        // Encrypt the vote with the election public key.
        auto cipher = elgamalEncrypt(vote, *nonce, key);

        // 生成零知识证明，证明密文中的投票值为 0 或 1，
        // 同时不公开具体投票选择。
        // Generate a zero-knowledge proof that the encrypted vote
        // is either 0 or 1 without revealing the actual selection.
        auto proof = DisjunctiveChaumPedersenProof::make(*cipher, *nonce, key, context, vote);

        // 将零知识证明的九个公开字段序列化为 JSON。
        // Serialize the nine public proof fields into JSON.
        QJsonObject proofData{
            {"a0", hex(*proof->getProofZeroPad())},
            {"b0", hex(*proof->getProofZeroData())},
            {"a1", hex(*proof->getProofOnePad())},
            {"b1", hex(*proof->getProofOneData())},
            {"c0", hex(*proof->getProofZeroChallenge())},
            {"c1", hex(*proof->getProofOneChallenge())},
            {"c", hex(*proof->getChallenge())},
            {"v0", hex(*proof->getProofZeroResponse())},
            {"v1", hex(*proof->getProofOneResponse())}
        };

        // 仅返回密文和公开证明，不包含明文选票、nonce 或私钥。
        // Return only the ciphertext and public proof, excluding
        // the plaintext vote, nonce and secret key.
        return QJsonObject{{"pad", hex(*cipher->getPad())}, {"data", hex(*cipher->getData())}, {"proof", proofData}};
    }


    // ============================================================================
    // 选票验证 / Ballot verification
    // ============================================================================

    // 从收到的 JSON 数据中恢复密文并验证零知识证明。
    // Reconstruct the ciphertext from received JSON and verify its proof.
    std::unique_ptr<ElGamalCiphertext> verifyBallot(const QJsonObject& ballot, const ElementModP& key,
                                                    const ElementModQ& context)
    {
        // 根据 pad 和 data 重建 ElGamal 密文。
        // Reconstruct the ElGamal ciphertext from its pad and data.
        auto cipher = std::make_unique<ElGamalCiphertext>(readP(ballot, "pad"), readP(ballot, "data"));

        // 提取 JSON 中的零知识证明对象。
        // Extract the zero-knowledge proof object from JSON.
        const auto p = ballot.value("proof").toObject();

        // 使用发送方提供的九个字段重建证明，而不是重新生成证明。
        // Reconstruct the received proof instead of generating a new one.
        DisjunctiveChaumPedersenProof proof(readP(p, "a0"), readP(p, "b0"), readP(p, "a1"), readP(p, "b1"),
                                            readQ(p, "c0"), readQ(p, "c1"), readQ(p, "c"), readQ(p, "v0"),
                                            readQ(p, "v1"));

        // 使用密文、公钥及选举上下文验证证明。
        // Verify the proof against the ciphertext, public key and election context.
        if (!proof.isValid(*cipher, key, context))
        {
            throw std::invalid_argument("Invalid ballot proof");
        }

        // 仅返回通过证明验证的密文，供后续同态计票使用。
        // Return the verified ciphertext for subsequent homomorphic tallying.
        return cipher;
    }


    // ============================================================================
    // 自检 / Self-test
    // ============================================================================

    bool selfTest()
    {
        // 创建测试密钥对及随机选举上下文。
        // Create a test key pair and a random demo election context.
        auto pair = newKeyPair();
        const auto& key = *pair->getPublicKey();
        auto context = nonzeroRandom();


        // ------------------------------------------------------------------------
        // 测试 1：JSON 序列化、零知识证明验证与同态计票
        // Test 1: JSON round-trip, proof verification and homomorphic tallying
        // ------------------------------------------------------------------------

        // 模拟选票通过 XMPP 进行传输的过程。
        // Simulate ballot serialization and transmission over XMPP.
        auto roundTrip = [&](uint64_t vote)
        {
            // 加密选票并将 JSON 对象转换为字节数组。
            // Encrypt the vote and serialize the JSON object into bytes.
            auto bytes = QJsonDocument(makeBallot(vote, key, *context)).toJson(QJsonDocument::Compact);

            // 模拟接收方将字节数组恢复为 JSON 对象。
            // Simulate the receiver parsing the bytes back into a JSON object.
            auto object = QJsonDocument::fromJson(bytes).object();

            // 验证选票并返回通过验证的密文。
            // Verify the ballot and return its verified ciphertext.
            return verifyBallot(object, key, *context);
        };

        // 模拟两个投票者，分别投 1 和 0。
        // Simulate two voters casting votes of 1 and 0.
        auto a = roundTrip(1);
        auto b = roundTrip(0);

        // 在不解密单张选票的情况下累加密文。
        // Aggregate the ciphertexts without decrypting individual ballots.
        auto total = a->elgamalAdd(*b);

        // 解密聚合密文，正确结果应为 1 + 0 = 1。
        // Decrypt the aggregate; the expected result is 1 + 0 = 1.
        if (total->decrypt(*pair->getSecretKey(), key) != 1)
        {
            qCritical() << "FAIL: aggregate decryption";
            return false;
        }

        qInfo() << "PASS: binary proof JSON round-trip and homomorphic tally";


        // ------------------------------------------------------------------------
        // 测试 2：拒绝不合法的选票
        // Test 2: Reject an illegal ballot with a mismatched proof
        // ------------------------------------------------------------------------

        // 创建一张合法选票及其零知识证明。
        // Create a valid ballot and its zero-knowledge proof.
        auto valid = makeBallot(1, key, *context);

        // 绕过 makeBallot 的二元限制，直接将非法投票值 2 加密。
        // Bypass the binary restriction in makeBallot and encrypt
        // the illegal vote value 2 directly.
        auto nonce = nonzeroRandom();
        auto illegal = elgamalEncrypt(2, *nonce, key);

        // 使用非法密文替换合法选票的密文，但保留原来的证明。
        // Replace the valid ciphertext with the illegal ciphertext
        // while keeping the original proof unchanged.
        auto tampered = valid;
        tampered["pad"] = hex(*illegal->getPad());
        tampered["data"] = hex(*illegal->getData());

        // 判断指定选票是否被验证函数拒绝。
        // Check whether the given ballot is rejected by verification.
        auto rejected = [&](const QJsonObject& object, const ElementModQ& hash)
        {
            try
            {
                verifyBallot(object, key, hash);
                return false;
            }
            catch (const std::invalid_argument&)
            {
                return true;
            }
        };

        // 非法密文与原有证明不匹配，应当被拒绝。
        // The illegal ciphertext does not match the original proof
        // and should therefore be rejected.
        if (!rejected(tampered, *context))
        {
            qCritical() << "FAIL: mismatched proof accepted";
            return false;
        }

        qInfo() << "PASS: illegal ciphertext with mismatched proof rejected";


        // ------------------------------------------------------------------------
        // 测试 3：拒绝错误的选举上下文
        // Test 3: Reject an incorrect election context
        // ------------------------------------------------------------------------

        // 生成另一个随机上下文，模拟不同的选举。
        // Generate another random context to simulate a different election.
        auto otherContext = nonzeroRandom();

        // 使用错误的上下文验证原有选票，预期验证失败。
        // Verify the original ballot using the wrong context.
        // Verification is expected to fail.
        if (!rejected(valid, *otherContext))
        {
            qCritical() << "FAIL: wrong context accepted";
            return false;
        }

        qInfo() << "PASS: wrong election context rejected";


        // ------------------------------------------------------------------------
        // 测试 4：拒绝格式错误的数据
        // Test 4: Reject malformed payloads
        // ------------------------------------------------------------------------

        // 将合法密文的 pad 字段替换为非法字符串。
        // Replace the valid ciphertext's pad with an invalid string.
        auto malformed = valid;
        malformed["pad"] = "not-hex";

        // checkedHex 应当检测到错误并抛出异常。
        // checkedHex should detect the malformed field and throw an exception.
        if (!rejected(malformed, *context))
        {
            qCritical() << "FAIL: malformed payload accepted";
            return false;
        }

        qInfo() << "PASS: malformed payload rejected";

        // 所有自检项目均通过。
        // All self-tests have passed.
        return true;
    }
}

#pragma once

#include <memory>
#include <optional>
#include <cstdint>
#include <QJsonObject>
#include <electionguard/chaum_pedersen.hpp>

namespace kast
{
    using namespace electionguard;

    // 加密二元选票（0 或 1），并生成对应的零知识证明。
    // Encrypt a binary vote (0 or 1) and generate its zero-knowledge proof.
    QJsonObject makeBallot(uint64_t vote, const ElementModP& key, const ElementModQ& context);

    // 从 JSON 中重建密文和零知识证明，验证失败时抛出异常。
    // Reconstruct the ciphertext and proof from JSON, throwing on verification failure.
    std::unique_ptr<ElGamalCiphertext> verifyBallot(const QJsonObject& ballot, const ElementModP& key,
                                                    const ElementModQ& context);

    // 从 JSON 中读取并重建模 P 元素。
    // Read and reconstruct a modulo-P element from JSON.
    std::unique_ptr<ElementModP> readP(const QJsonObject& object, const QString& field);

    // 从 JSON 中读取并重建模 Q 元素。
    // Read and reconstruct a modulo-Q element from JSON.
    std::unique_ptr<ElementModQ> readQ(const QJsonObject& object, const QString& field);

    // 随机生成 ElGamal 公钥和私钥。
    // Generate a random ElGamal public-private key pair.
    std::unique_ptr<ElGamalKeyPair> newKeyPair();

    // 生成非零的随机模 Q 元素。
    // Generate a non-zero random modulo-Q element.
    std::unique_ptr<ElementModQ> nonzeroRandom();

    // 将模 P 元素转换为十六进制字符串。
    // Convert a modulo-P element to a hexadecimal string.
    QString hex(const ElementModP& element);

    // 将模 Q 元素转换为十六进制字符串。
    // Convert a modulo-Q element to a hexadecimal string.
    QString hex(const ElementModQ& element);

    // 测试选票加密、验证、序列化及同态计票功能。
    // Test ballot encryption, verification, serialization and homomorphic tallying.
    bool selfTest();
}

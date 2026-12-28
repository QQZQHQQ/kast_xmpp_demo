#pragma once

#include <memory>
#include <optional>
#include <cstdint>
#include <QJsonObject>
#include <electionguard/chaum_pedersen.hpp>

namespace kast
{
    using namespace electionguard;

    // Generate an encrypted binary selection and its public proof.
    QJsonObject makeBallot(uint64_t vote, const ElementModP& key, const ElementModQ& context);

    // Reconstruct and verify untrusted JSON. Invalid proofs throw.
    std::unique_ptr<ElGamalCiphertext> verifyBallot(const QJsonObject& ballot, const ElementModP& key,
                                                    const ElementModQ& context);

    std::unique_ptr<ElementModP> readP(const QJsonObject& object, const QString& field);

    std::unique_ptr<ElementModQ> readQ(const QJsonObject& object, const QString& field);

    std::unique_ptr<ElGamalKeyPair> newKeyPair();

    std::unique_ptr<ElementModQ> nonzeroRandom();

    QString hex(const ElementModP& element);

    QString hex(const ElementModQ& element);
    bool selfTest();
}

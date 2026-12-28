#include "ballot.hpp"
#include <QDebug>
#include <QJsonDocument>
#include <QRegularExpression>
#include <stdexcept>

namespace kast
{
    QString hex(const ElementModP& element)
    {
        return QString::fromStdString(element.toHex());
    }

    QString hex(const ElementModQ& element)
    {
        return QString::fromStdString(element.toHex());
    }

    // Reject missing fields, oversized input and non-hexadecimal data.
    static std::string checkedHex(const QJsonObject& object, const QString& field, int maxDigits)
    {
        static const QRegularExpression pattern("\\A[0-9a-fA-F]+\\z");
        const auto value = object.value(field).toString();
        if (value.size() > maxDigits || !pattern.match(value).hasMatch())
        {
            throw std::invalid_argument("Invalid hex field: " + field.toStdString());
        }
        return value.toStdString();
    }

    std::unique_ptr<ElementModP> readP(const QJsonObject& object, const QString& field)
    {
        return ElementModP::fromHex(checkedHex(object, field, 1024));
    }

    std::unique_ptr<ElementModQ> readQ(const QJsonObject& object, const QString& field)
    {
        return ElementModQ::fromHex(checkedHex(object, field, 64));
    }

    std::unique_ptr<ElementModQ> nonzeroRandom()
    {
        auto value = rand_q();
        while (*value == ZERO_MOD_Q())
        {
            value = rand_q();
        }
        return value;
    }

    std::unique_ptr<ElGamalKeyPair> newKeyPair()
    {
        auto secret = nonzeroRandom();
        while (*secret < TWO_MOD_Q())
        {
            secret = nonzeroRandom();
        }
        return ElGamalKeyPair::fromSecret(*secret, false);
    }

    QJsonObject makeBallot(uint64_t vote, const ElementModP& key, const ElementModQ& context)
    {
        if (vote > 1)
        {
            throw std::invalid_argument("Vote must be 0 or 1");
        }

        auto nonce = nonzeroRandom();
        auto cipher = elgamalEncrypt(vote, *nonce, key);
        auto proof = DisjunctiveChaumPedersenProof::make(*cipher, *nonce, key, context, vote);

        // Only public ciphertext and proof fields are transmitted.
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

        return QJsonObject{{"pad", hex(*cipher->getPad())}, {"data", hex(*cipher->getData())}, {"proof", proofData}};
    }

    std::unique_ptr<ElGamalCiphertext> verifyBallot(const QJsonObject& ballot, const ElementModP& key,
                                                    const ElementModQ& context)
    {
        auto cipher = std::make_unique<ElGamalCiphertext>(readP(ballot, "pad"), readP(ballot, "data"));
        const auto p = ballot.value("proof").toObject();

        // Reconstruct a received proof; do not generate a new proof here.
        DisjunctiveChaumPedersenProof proof(readP(p, "a0"), readP(p, "b0"), readP(p, "a1"), readP(p, "b1"),
                                            readQ(p, "c0"), readQ(p, "c1"), readQ(p, "c"), readQ(p, "v0"),
                                            readQ(p, "v1"));

        if (!proof.isValid(*cipher, key, context))
        {
            throw std::invalid_argument("Invalid ballot proof");
        }

        return cipher;
    }

    bool selfTest()
    {
        auto pair = newKeyPair();
        const auto& key = *pair->getPublicKey();
        auto context = nonzeroRandom();

        // Round trip through bytes, as if XMPP had delivered the JSON.
        auto roundTrip = [&](uint64_t vote)
        {
            auto bytes = QJsonDocument(makeBallot(vote, key, *context)).toJson(QJsonDocument::Compact);
            auto object = QJsonDocument::fromJson(bytes).object();
            return verifyBallot(object, key, *context);
        };

        auto a = roundTrip(1);
        auto b = roundTrip(0);
        auto total = a->elgamalAdd(*b);
        if (total->decrypt(*pair->getSecretKey(), key) != 1)
        {
            qCritical() << "FAIL: aggregate decryption";
            return false;
        }
        qInfo() << "PASS: binary proof JSON round-trip and homomorphic tally";

        auto valid = makeBallot(1, key, *context);
        auto nonce = nonzeroRandom();
        auto illegal = elgamalEncrypt(2, *nonce, key);

        // Attach an honest vote's proof to a ciphertext of an illegal vote.
        auto tampered = valid;
        tampered["pad"] = hex(*illegal->getPad());
        tampered["data"] = hex(*illegal->getData());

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

        if (!rejected(tampered, *context))
        {
            qCritical() << "FAIL: mismatched proof accepted";
            return false;
        }
        qInfo() << "PASS: illegal ciphertext with mismatched proof rejected";

        auto otherContext = nonzeroRandom();
        if (!rejected(valid, *otherContext))
        {
            qCritical() << "FAIL: wrong context accepted";
            return false;
        }
        qInfo() << "PASS: wrong election context rejected";
        auto malformed = valid;
        malformed["pad"] = "not-hex";
        if (!rejected(malformed, *context))
        {
            qCritical() << "FAIL: malformed payload accepted";
            return false;
        }
        qInfo() << "PASS: malformed payload rejected";
        return true;
    }
}

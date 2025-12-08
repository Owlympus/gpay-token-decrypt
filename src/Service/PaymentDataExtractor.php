<?php

namespace Owlympus\GpayTokenDecrypt\Service;

use OpenSSLAsymmetricKey;
use Owlympus\GpayTokenDecrypt\Client;
use Owlympus\GpayTokenDecrypt\Exception\GooglePayKeysException;
use Owlympus\GpayTokenDecrypt\Model\GooglePayToken;

class PaymentDataExtractor
{
    /**
     * @throws GooglePayKeysException
     */
    private function getSharedKey(OpenSSLAsymmetricKey $privateKey, string $ephemeralPubKey): string
    {
        $ephemeralBytes = base64_decode($ephemeralPubKey);
        if ($ephemeralBytes === false) {
            throw new GooglePayKeysException('Cannot decode ephemeral public key.');
        }

        if (strlen($ephemeralBytes) !== 65 || $ephemeralBytes[0] !== "\x04") {
            throw new GooglePayKeysException('Invalid uncompressed EC point.');
        }

        $pubKeyPem = $this->convertRawEcPointToPem($ephemeralBytes);
        $peerPublicKey = openssl_pkey_get_public($pubKeyPem);
        if ($peerPublicKey === false) {
            throw new GooglePayKeysException('Invalid ephemeral public key.');
        }

        $shared = openssl_pkey_derive($peerPublicKey, $privateKey);
        if ($shared === false) {
            throw new GooglePayKeysException('Cannot derive private key with ephemeral public key.');
        }

        return bin2hex($shared);
    }

    /**
     * @throws GooglePayKeysException
     */
    private function getDerivedKey(string $sharedKey, string $ephemeralPubKey): string
    {
        $ephemeralBytes = base64_decode($ephemeralPubKey);
        if ($ephemeralBytes === false) {
            throw new GooglePayKeysException('Cannot decode ephemeral public key.');
        }

        $sharedBin = hex2bin($sharedKey);
        if ($sharedBin === false) {
            throw new GooglePayKeysException('Invalid shared key (hex).');
        }

        return hash_hkdf(
            algo: 'sha256',
            key: $ephemeralBytes . $sharedBin,
            length: 64,
            info: Client::SENDER,
            salt: str_repeat("\0", 32),
        );
    }

    private function convertRawEcPointToPem(string $rawEcPoint): string
    {
        $ecPubKeyDer = hex2bin(
            '3059' .                // Sequence
            '3013' .                      // Sequence
            '0607' . '2a8648ce3d0201' .   // id-ecPublicKey
            '0608' . '2a8648ce3d030107' . // prime256v1 OID
            '0342' .                      // Bit string (66 bytes)
            '00' . bin2hex($rawEcPoint)   // 0x00 + raw EC point
        );

        return
            "-----BEGIN PUBLIC KEY-----\n" .
            chunk_split(
                string: base64_encode($ecPubKeyDer),
                length: 64,
                separator: PHP_EOL,
            ) .
            "-----END PUBLIC KEY-----";
    }

    /**
     * @throws GooglePayKeysException
     */
    private function decryptMessage(string $encryptedMessage, string $symmetricEncryptionKey): string
    {
        $symmetricEncryptionBin = hex2bin($symmetricEncryptionKey);
        if ($symmetricEncryptionBin === false) {
            throw new GooglePayKeysException('Invalid symmetric key (hex).');
        }

        $encryptedBytes = base64_decode($encryptedMessage);
        if ($encryptedBytes === false) {
            throw new GooglePayKeysException('Cannot decode encrypted message.');
        }

        $decryptedMessage = openssl_decrypt(
            data: $encryptedBytes,
            cipher_algo: 'AES-256-CTR',
            passphrase: $symmetricEncryptionBin,
            options: OPENSSL_RAW_DATA,
            iv: str_repeat("\0", 16),
        );
        if ($decryptedMessage === false) {
            throw new GooglePayKeysException('Cannot decrypt message.');
        }

        return $decryptedMessage;
    }

    /**
     * @throws GooglePayKeysException
     */
    public function extract(OpenSSLAsymmetricKey $privateKey, GooglePayToken $googlePayToken): string
    {
        $sharedKey = $this->getSharedKey(
            privateKey: $privateKey,
            ephemeralPubKey: $googlePayToken->getSignedMessage()->getEphemeralPublicKey(),
        );
        $derivedKey = $this->getDerivedKey(
            sharedKey: $sharedKey,
            ephemeralPubKey: $googlePayToken->getSignedMessage()->getEphemeralPublicKey(),
        );

        $derivedBin = bin2hex($derivedKey);
        $symmetricEncryptionKey = substr($derivedBin, 0, 64);
        $macKey = substr($derivedBin, 64);

        SignatureVerifier::verifyMessageHmac(
            macKey: $macKey,
            tag: $googlePayToken->getSignedMessage()->getTag(),
            encryptedMessage: $googlePayToken->getSignedMessage()->getEncryptedMessage(),
        );

        return $this->decryptMessage(
            encryptedMessage: $googlePayToken->getSignedMessage()->getEncryptedMessage(),
            symmetricEncryptionKey: $symmetricEncryptionKey,
        );
    }
}
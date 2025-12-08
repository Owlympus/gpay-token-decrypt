<?php

namespace Owlympus\GpayTokenDecrypt\Service;

use JsonException;
use Owlympus\GpayTokenDecrypt\Client;
use Owlympus\GpayTokenDecrypt\Enum\EnvironmentEnum;
use Owlympus\GpayTokenDecrypt\Enum\ProtocolVersionEnum;
use Owlympus\GpayTokenDecrypt\Exception\GooglePayKeysException;
use Owlympus\GpayTokenDecrypt\Exception\GooglePaySignatureException;
use Owlympus\GpayTokenDecrypt\Model\GooglePayToken;
use Owlympus\GpayTokenDecrypt\Model\IntermediateSigningKey;
use Owlympus\GpayTokenDecrypt\Model\RootSigningKey;
use Owlympus\GpayTokenDecrypt\Model\RootSigningKeys;
use Psr\SimpleCache\CacheInterface;
use Psr\SimpleCache\InvalidArgumentException;

class SignatureVerifier
{
    private const string CACHE_KEY_PROD = 'gpay_root_keys_prod';
    private const string CACHE_KEY_TEST = 'gpay_root_keys_test';

    private const string ENDPOINT_PROD = 'https://payments.developers.google.com/paymentmethodtoken/keys.json';
    private const string ENDPOINT_TEST = 'https://payments.developers.google.com/paymentmethodtoken/test/keys.json';

    public function __construct(
        private readonly CacheInterface $cache,
        private readonly EnvironmentEnum $env = EnvironmentEnum::DEVELOPMENT,
    ) {
    }

    /**
     * @throws GooglePayKeysException
     * @throws InvalidArgumentException
     */
    private function getRootSigningKeys(): RootSigningKeys
    {
        if ($this->env === EnvironmentEnum::PRODUCTION) {
            if ($this->cache->has(self::CACHE_KEY_PROD)) {
                return $this->decodeSigningKeys($this->cache->get(self::CACHE_KEY_PROD));
            }
            $rawKeys = @file_get_contents(self::ENDPOINT_PROD);
        } else {
            if ($this->cache->has(self::CACHE_KEY_TEST)) {
                return $this->decodeSigningKeys($this->cache->get(self::CACHE_KEY_TEST));
            }
            $rawKeys = @file_get_contents(self::ENDPOINT_TEST);
        }

        if ($rawKeys === false) {
            throw new GooglePayKeysException(sprintf(
                'Unable to fetch Google root keys from %s',
                $this->env === EnvironmentEnum::PRODUCTION
                    ? self::CACHE_KEY_PROD
                    : self::CACHE_KEY_TEST,
            ));
        }

        try {
            $rawSigningKeys = json_decode(
                json: $rawKeys,
                associative: true,
                flags: JSON_THROW_ON_ERROR,
            );
        } catch (JsonException $e) {
            throw new GooglePayKeysException('Malformed Google keys.json', $e->getCode(), $e);
        }

        $now = time();
        $expiration = array_reduce($rawSigningKeys['keys'], function ($carry, array $item) {
            if (!empty($item["keyExpiration"]) && $carry < (int)$item["keyExpiration"]) {
                $carry = (int)$item["keyExpiration"];
            }

            return $carry;
        });

        $this->cache->set(
            key: $this->env === EnvironmentEnum::PRODUCTION
                ? self::CACHE_KEY_PROD
                : self::CACHE_KEY_TEST,
            value: $rawSigningKeys,
            ttl: ($expiration / 1000) - $now,
        );

        return $this->decodeSigningKeys($rawSigningKeys);
    }

    private function decodeSigningKeys(array $data): RootSigningKeys
    {
        return new RootSigningKeys(keys: array_map(
            static fn(array $item) => new RootSigningKey(
                keyValue: $item['keyValue'],
                protocolVersion: ProtocolVersionEnum::from($item['protocolVersion']),
                keyExpiration: $item['keyExpiration'] ?? null,
            ),
            $data["keys"],
        ));
    }

    private function buildSignedStringForIntermediateSigningKeySignature(
        IntermediateSigningKey $intermediateSigningKey,
        ProtocolVersionEnum $protocolVersion,
    ): string {
        return
            pack('V', strlen(Client::SENDER)) . Client::SENDER .
            pack('V', strlen($protocolVersion->value)) . $protocolVersion->value .
            pack('V', strlen($intermediateSigningKey->getRawSignedKey())) . $intermediateSigningKey->getRawSignedKey();
    }

    private function buildSignedStringForMessageSignature(
        ProtocolVersionEnum $protocolVersion,
        string $merchantId,
        string $signedKey,
    ): string {
        return
            pack('V', strlen(Client::SENDER)) . Client::SENDER .
            pack('V', strlen('merchant:' . $merchantId)) . 'merchant:' . $merchantId .
            pack('V', strlen($protocolVersion->value)) . $protocolVersion->value .
            pack('V', strlen($signedKey)) . $signedKey;
    }

    /**
     * @throws GooglePaySignatureException
     * @throws InvalidArgumentException
     * @throws GooglePayKeysException
     */
    private function verifyIntermediateSigningKeySignature(GooglePayToken $googlePayToken): void
    {
        $rootSigningKeys = $this->getRootSigningKeys();
        $rootSigningKey = array_find(
            $rootSigningKeys->getKeys(),
            static fn(RootSigningKey $key) => $key->getProtocolVersion() === ProtocolVersionEnum::ECv2SigningOnly,
        );

        $signedString = $this->buildSignedStringForIntermediateSigningKeySignature(
            $googlePayToken->getIntermediateSigningKey(),
            $googlePayToken->getProtocolVersion(),
        );

        $pemKeyRaw = "-----BEGIN PUBLIC KEY-----\n";
        $pemKeyRaw .= chunk_split(
            string: $rootSigningKey->getKeyValue(),
            length: 64,
            separator: PHP_EOL,
        );
        $pemKeyRaw .= "-----END PUBLIC KEY-----\n";
        $pemKey = openssl_pkey_get_public($pemKeyRaw);

        $result = openssl_verify(
            data: $signedString,
            signature: base64_decode($googlePayToken->getIntermediateSigningKey()->getSignatures()[0]),
            public_key: $pemKey,
            algorithm: OPENSSL_ALGO_SHA256,
        );

        if ($result !== 1) {
            throw new GooglePaySignatureException('Unable to verify signature');
        }
    }

    /**
     * @throws GooglePaySignatureException
     */
    private function verifyMessageSignature(GooglePayToken $googlePayToken, string $merchantId): void
    {
        $signedString = $this->buildSignedStringForMessageSignature(
            protocolVersion: $googlePayToken->getProtocolVersion(),
            merchantId: $merchantId,
            signedKey: $googlePayToken->getRawSignedMessage(),
        );

        $pemKeyRaw = "-----BEGIN PUBLIC KEY-----\n";
        $pemKeyRaw .= chunk_split(
            string: $googlePayToken->getIntermediateSigningKey()->getSignedKey()->getKeyValue(),
            length: 64,
            separator: PHP_EOL,
        );
        $pemKeyRaw .= "-----END PUBLIC KEY-----\n";
        $pemKey = openssl_pkey_get_public($pemKeyRaw);

        $result = openssl_verify(
            data: $signedString,
            signature: base64_decode($googlePayToken->getSignature()),
            public_key: $pemKey,
            algorithm: OPENSSL_ALGO_SHA256,
        );

        if ($result !== 1) {
            throw new GooglePaySignatureException('Unable to verify signature');
        }
    }

    public static function verifyMessageHmac(string $macKey, string $tag, string $encryptedMessage)
    {
        $macBin = hex2bin($macKey);
        if ($macBin === false) {
            throw new GooglePayKeysException('Invalid MAC key (hex)');
        }

        $encryptedBytes = base64_decode($encryptedMessage, true);
        if ($encryptedBytes === false) {
            throw new GooglePayKeysException('Cannot decode encrypted message.');
        }

        $calculateHmac = hash_hmac('sha256', $encryptedBytes, $macBin, true);
        $calculatedTag = base64_encode($calculateHmac);

        if (!hash_equals($calculatedTag, $tag)) {
            throw new GooglePayKeysException('Tag is not valid MAC for the encrypted message.');
        }
    }

    /**
     * @throws GooglePaySignatureException
     * @throws InvalidArgumentException
     * @throws GooglePayKeysException
     */
    public function verifyTokenIntegrity(GooglePayToken $googlePayToken, string $merchantId): void
    {
        $this->verifyIntermediateSigningKeySignature($googlePayToken);
        $this->verifyMessageSignature($googlePayToken, $merchantId);
    }
}

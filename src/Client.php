<?php declare(strict_types=1);

namespace Owlympus\GpayTokenDecrypt;

use Exception;
use JsonException;
use OpenSSLAsymmetricKey;
use Owlympus\GpayTokenDecrypt\Enum\AuthMethodEnum;
use Owlympus\GpayTokenDecrypt\Enum\EnvironmentEnum;
use Owlympus\GpayTokenDecrypt\Enum\PaymentMethodEnum;
use Owlympus\GpayTokenDecrypt\Enum\ProtocolVersionEnum;
use Owlympus\GpayTokenDecrypt\Exception\GooglePayKeysException;
use Owlympus\GpayTokenDecrypt\Exception\GooglePaySignatureException;
use Owlympus\GpayTokenDecrypt\Model\GooglePayToken;
use Owlympus\GpayTokenDecrypt\Model\IntermediateSigningKey;
use Owlympus\GpayTokenDecrypt\Model\PaymentData;
use Owlympus\GpayTokenDecrypt\Model\PaymentMethodDetailsCryptogram3DS;
use Owlympus\GpayTokenDecrypt\Model\PaymentMethodDetailsPanOnly;
use Owlympus\GpayTokenDecrypt\Model\SignedKey;
use Owlympus\GpayTokenDecrypt\Model\SignedMessage;
use Owlympus\GpayTokenDecrypt\Service\PaymentDataExtractor;
use Owlympus\GpayTokenDecrypt\Service\SignatureVerifier;
use Psr\SimpleCache\CacheInterface;
use Psr\SimpleCache\InvalidArgumentException;

class Client
{
    public const string SENDER = 'Google';

    private PaymentDataExtractor $paymentDataExtractor;
    private SignatureVerifier $signatureVerifier;

    public function __construct(
        readonly CacheInterface  $cache,
        readonly EnvironmentEnum $env = EnvironmentEnum::DEVELOPMENT,
    ) {
        $this->signatureVerifier = new SignatureVerifier($cache, $env);
        $this->paymentDataExtractor = new PaymentDataExtractor();
    }

    /**
     * @throws JsonException
     */
    private function decodeToken(string $token): GooglePayToken
    {
        $decodedToken = json_decode(
            json: $token,
            associative: true,
            flags: JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_LINE_TERMINATORS | JSON_UNESCAPED_UNICODE,
        );
        $decodedToken['rawSignedMessage'] = $decodedToken['signedMessage'];
        $decodedToken['signedMessage'] = json_decode($decodedToken['signedMessage'], true);
        $decodedToken['intermediateSigningKey']['rawSignedKey'] = $decodedToken['intermediateSigningKey']['signedKey'];
        $decodedToken['intermediateSigningKey']['signedKey'] = json_decode($decodedToken['intermediateSigningKey']['signedKey'], true);

        return new GooglePayToken(
            protocolVersion: ProtocolVersionEnum::from($decodedToken['protocolVersion']),
            signature: $decodedToken['signature'],
            intermediateSigningKey: new IntermediateSigningKey(
                signedKey: new SignedKey(
                    keyExpiration: $decodedToken['intermediateSigningKey']['signedKey']['keyExpiration'],
                    keyValue: $decodedToken['intermediateSigningKey']['signedKey']['keyValue'],
                ),
                rawSignedKey: $decodedToken['intermediateSigningKey']['rawSignedKey'],
                signatures: $decodedToken['intermediateSigningKey']['signatures'],
            ),
            signedMessage: new SignedMessage(
                encryptedMessage: $decodedToken['signedMessage']['encryptedMessage'],
                ephemeralPublicKey: $decodedToken['signedMessage']['ephemeralPublicKey'],
                tag: $decodedToken['signedMessage']['tag'],
            ),
            rawSignedMessage: $decodedToken['rawSignedMessage'],
        );
    }

    /**
     * @throws GooglePaySignatureException
     * @throws GooglePayKeysException
     * @throws InvalidArgumentException
     * @throws JsonException
     * @throws Exception
     */
    public function decryptToken(OpenSSLAsymmetricKey $privateKey, string $merchantId, string $token): PaymentData
    {
        $token = $this->decodeToken($token);

        $this->signatureVerifier->verifyTokenIntegrity($token, $merchantId);

        $rawData = $this->paymentDataExtractor->extract($privateKey, $token);

        $data = json_decode(
            json: $rawData,
            associative: true,
            flags: JSON_THROW_ON_ERROR,
        );

        return new PaymentData(
            paymentMethod: PaymentMethodEnum::from($data['paymentMethod']),
            paymentMethodDetails: match (AuthMethodEnum::tryFrom($data['paymentMethodDetails']['authMethod'])) {
                AuthMethodEnum::CRYPTOGRAM_3DS => new PaymentMethodDetailsCryptogram3DS(
                    pan: $data['paymentMethodDetails']['pan'],
                    expirationMonth: $data['paymentMethodDetails']['expirationMonth'],
                    expirationYear: $data['paymentMethodDetails']['expirationYear'],
                    cryptogram: $data['paymentMethodDetails']['cryptogram'],
                    eciIndicator: $data['paymentMethodDetails']['eciIndicator'],
                ),
                AuthMethodEnum::PAN_ONLY => new PaymentMethodDetailsPanOnly(
                    pan: $data['paymentMethodDetails']['pan'],
                    expirationMonth: $data['paymentMethodDetails']['expirationMonth'],
                    expirationYear: $data['paymentMethodDetails']['expirationYear'],
                ),
                default => throw new Exception('Unsupported payment method'),
            },
            messageId: $data['messageId'],
            messageExpiration: $data['messageExpiration'],
        );
    }
}
<?php

namespace Owlympus\GpayTokenDecrypt\Model;

use Owlympus\GpayTokenDecrypt\Enum\ProtocolVersionEnum;

readonly class GooglePayToken
{
    public function __construct(
        private ProtocolVersionEnum $protocolVersion,
        private string $signature,
        private IntermediateSigningKey $intermediateSigningKey,
        private SignedMessage $signedMessage,
        private string $rawSignedMessage,
    ) {
    }

    public function getProtocolVersion(): ProtocolVersionEnum
    {
        return $this->protocolVersion;
    }

    public function getSignature(): string
    {
        return $this->signature;
    }

    public function getIntermediateSigningKey(): IntermediateSigningKey
    {
        return $this->intermediateSigningKey;
    }

    public function getSignedMessage(): SignedMessage
    {
        return $this->signedMessage;
    }

    public function getRawSignedMessage(): string
    {
        return $this->rawSignedMessage;
    }
}
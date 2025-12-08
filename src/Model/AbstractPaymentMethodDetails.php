<?php

namespace Owlympus\GpayTokenDecrypt\Model;

use Owlympus\GpayTokenDecrypt\Enum\AuthMethodEnum;

abstract readonly class AbstractPaymentMethodDetails
{
    public function __construct(
        private AuthMethodEnum $authMethod,
        private string $pan,
        private int $expirationMonth,
        private int $expirationYear,
    ) {
    }

    public function getAuthMethod(): AuthMethodEnum
    {
        return $this->authMethod;
    }

    public function getPan(): string
    {
        return $this->pan;
    }

    public function getExpirationMonth(): int
    {
        return $this->expirationMonth;
    }

    public function getExpirationYear(): int
    {
        return $this->expirationYear;
    }
}
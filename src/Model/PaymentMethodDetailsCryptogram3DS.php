<?php

namespace Owlympus\GpayTokenDecrypt\Model;

use Owlympus\GpayTokenDecrypt\Enum\AuthMethodEnum;

readonly class PaymentMethodDetailsCryptogram3DS extends AbstractPaymentMethodDetails
{
    public function __construct(
        string $pan,
        int $expirationMonth,
        int $expirationYear,
        private string $cryptogram,
        private string $eciIndicator,
    ) {
        parent::__construct(
            authMethod: AuthMethodEnum::CRYPTOGRAM_3DS,
            pan: $pan,
            expirationMonth: $expirationMonth,
            expirationYear: $expirationYear,
        );
    }

    public function getCryptogram(): string
    {
        return $this->cryptogram;
    }

    public function getEciIndicator(): string
    {
        return $this->eciIndicator;
    }
}
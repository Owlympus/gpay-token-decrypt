<?php

namespace Owlympus\GpayTokenDecrypt\Model;

use Owlympus\GpayTokenDecrypt\Enum\PaymentMethodEnum;

readonly class PaymentData
{
    public function __construct(
        private PaymentMethodEnum $paymentMethod,
        private AbstractPaymentMethodDetails $paymentMethodDetails,
        private string $messageId,
        private string $messageExpiration,
    ) {
    }

    public function getPaymentMethod(): PaymentMethodEnum
    {
        return $this->paymentMethod;
    }

    public function getPaymentMethodDetails(): AbstractPaymentMethodDetails
    {
        return $this->paymentMethodDetails;
    }

    public function getMessageId(): string
    {
        return $this->messageId;
    }

    public function getMessageExpiration(): string
    {
        return $this->messageExpiration;
    }
}
<?php

namespace Owlympus\GpayTokenDecrypt\Enum;

enum ProtocolVersionEnum: string
{
    case ECv1 = 'ECv1';
    case ECv2 = 'ECv2';
    case ECv2SigningOnly = 'ECv2SigningOnly';
}

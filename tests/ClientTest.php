<?php

namespace tests;

use Owlympus\GpayTokenDecrypt\Client;
use Owlympus\GpayTokenDecrypt\Model\RootSigningKeys;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

//#[CoversClass('Owlympus\GpayTokenDecrypt\Client')]
class ClientTest extends TestCase
{
    //public function testRetrieveRootSigningKeys()
    //{
    //    $client = new Client('test');
    //
    //    $keys = $client->getRootSigningKeys();
    //
    //    $this->assertInstanceOf(RootSigningKeys::class, $keys);
    //    $this->assertIsArray($keys->getKeys());
    //    $this->assertCount(3, $keys->getKeys());
    //}

    public function testDecryptToken()
    {
        $tokens = '{
  "protocolVersion":"ECv2",
  "signature":"MEQCIH6Q4OwQ0jAceFEkGF0JID6sJNXxOEi4r+mA7biRxqBQAiAondqoUpU/bdsrAOpZIsrHQS9nwiiNwOrr24RyPeHA0Q\u003d\u003d",
  "intermediateSigningKey":{
    "signedKey": "{\"keyExpiration\":\"1542323393147\",\"keyValue\":\"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/1+3HBVSbdv+j7NaArdgMyoSAM43yRydzqdg1TxodSzA96Dj4Mc1EiKroxxunavVIvdxGnJeFViTzFvzFRxyCw\\u003d\\u003d\"}",
    "signatures": ["MEYCIQCO2EIi48s8VTH+ilMEpoXLFfkxAwHjfPSCVED/QDSHmQIhALLJmrUlNAY8hDQRV/y1iKZGsWpeNmIP+z+tCQHQxP0v"]
  },
  "signedMessage":"{\"tag\":\"jpGz1F1Bcoi/fCNxI9n7Qrsw7i7KHrGtTf3NrRclt+U\\u003d\",\"ephemeralPublicKey\":\"BJatyFvFPPD21l8/uLP46Ta1hsKHndf8Z+tAgk+DEPQgYTkhHy19cF3h/bXs0tWTmZtnNm+vlVrKbRU9K8+7cZs\\u003d\",\"encryptedMessage\":\"mKOoXwi8OavZ\"}"
}';
        $client = new Client('test');
        $payload = $client->decryptToken($tokens);


    }
}
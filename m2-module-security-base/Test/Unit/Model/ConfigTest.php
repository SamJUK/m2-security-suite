<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Encryption\EncryptorInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class ConfigTest extends TestCase
{
    public function testDiscordLabelsAndSyntheticHostname(): void
    {
        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturnMap([
            ['samjuk_security/alerting/discord_project', 'default', null, ' Shop '],
            ['samjuk_security/alerting/discord_environment', 'default', null, ' Staging '],
            ['web/secure/base_url', 'default', null, '{{base_url}}'],
            ['web/unsecure/base_url', 'default', null, 'http://shop.example.test/store/'],
        ]);
        $config = new Config(
            $scope,
            $this->createMock(EncryptorInterface::class),
            $this->createMock(DeploymentConfig::class),
            new NoJitter()
        );
        self::assertSame('Shop', $config->getDiscordProject());
        self::assertSame('Staging', $config->getDiscordEnvironment());
        self::assertSame('shop.example.test', $config->getDiscordStoreHost());
        self::assertSame('Magento', $this->withValue(null)->getDiscordStoreHost());
    }

    public function testWebhookUrlsSupportEncryptedStorageAndEnvironmentOverrides(): void
    {
        foreach (['getSlackWebhookUrl', 'getWebhookUrl'] as $getter) {
            $url = 'https://example.invalid:8443/test?a=b';
            $this->assertSame($url, $this->config('0:3:cipher', $url)->$getter());
            $this->assertSame($url, $this->withValue($url)->$getter());
            $this->assertNull($this->config('0:3:unreadable', '')->$getter());
            $this->assertNull($this->config('0:3:bad', 'invalid')->$getter());
            $this->assertNull($this->withValue('')->$getter());
            $this->assertNull($this->withValue(null)->$getter());
        }
    }

    public function testUndecryptableWebhookDisablesTheDestination(): void
    {
        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturn('0:8443:bad');
        $encryptor = $this->createMock(EncryptorInterface::class);
        $encryptor->method('decrypt')->willThrowException(new \Exception('Not supported cipher version'));
        $config = new Config($scope, $encryptor, $this->createMock(DeploymentConfig::class), new NoJitter());
        $this->assertNull($config->getSlackWebhookUrl());
        $this->assertNull($config->getWebhookUrl());
    }

    public function testInstallSecretIsDecrypted(): void
    {
        $this->assertSame('abc123', $this->config('0:3:cipher', 'abc123')->getInstallSecret());
    }

    public function testInstallSecretFallsBackToCryptKeyDerivation(): void
    {
        $secret = $this->config(null, '')->getInstallSecret();
        $this->assertSame(hash_hmac('sha256', 'samjuk_security/install_secret', 'env-crypt-key'), $secret);
    }

    public function testJsonlFileIsConfinedToVarLog(): void
    {
        $this->assertSame('security-events.jsonl', $this->withValue(null)->getJsonlFile());
        $this->assertSame('siem.jsonl', $this->withValue('var/log/siem.jsonl')->getJsonlFile());
        $this->assertSame('security-events.jsonl', $this->withValue('../../pub/shell.php')->getJsonlFile());
        $this->assertSame('security-events.jsonl', $this->withValue('/etc/passwd')->getJsonlFile());
    }

    public function testAlertCapUsesTheStoredValueElseTheJitteredDefault(): void
    {
        $this->assertSame(50, $this->withValue(null)->getAlertCap());
        $this->assertSame(50, $this->withValue('')->getAlertCap());
        $this->assertSame(0, $this->withValue('0')->getAlertCap());
        $this->assertSame(120, $this->withValue('120')->getAlertCapWindow());
        $this->assertSame(60, $this->withValue('5')->getAlertCapWindow());
        $this->assertSame(600, $this->withValue(null)->getBlocklistLogThrottle());
    }

    private function config(?string $stored, string $decrypted): Config
    {
        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturn($stored);
        $encryptor = $this->createMock(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturn($decrypted);
        $deployment = $this->createMock(DeploymentConfig::class);
        $deployment->method('get')->with('crypt/key')->willReturn('env-crypt-key');
        return new Config($scope, $encryptor, $deployment, new NoJitter());
    }

    private function withValue(?string $value): Config
    {
        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturn($value);
        return new Config($scope, $this->createMock(EncryptorInterface::class), $this->createMock(DeploymentConfig::class), new NoJitter());
    }
}

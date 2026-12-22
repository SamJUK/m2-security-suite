<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Service\PathMatcher;

class PathMatcherTest extends TestCase
{
    public static function globs(): array
    {
        return [
            'exact' => ['app/etc/env.php', 'app/etc/env.php', true],
            'exact other file' => ['app/etc/env.php', 'app/etc/env.php.bak', false],
            'star stays in directory' => ['app/etc/*.xml', 'app/etc/di.xml', true],
            'star does not cross' => ['app/etc/*.xml', 'app/etc/sub/di.xml', false],
            'double star crosses' => ['vendor/magento/module-payment/**/*.php', 'vendor/magento/module-payment/Model/Method/Adapter.php', true],
            'double star matches zero dirs' => ['vendor/magento/module-payment/**/*.php', 'vendor/magento/module-payment/registration.php', true],
            'double star wrong package' => ['vendor/magento/module-payment/**/*.php', 'vendor/magento/module-paypal/Model/Api.php', false],
            'class' => ['vendor/composer/autoload_*.php', 'vendor/composer/autoload_static.php', true],
            'character class' => ['*.php[0-9]', 'shell.php7', true],
            'trailing slash is a directory' => ['generated/', 'generated/code/Magento/Foo.php', true],
            'trailing slash matches itself' => ['generated/', 'generated', true],
            'trailing slash is not a prefix' => ['generated/', 'generated2/x.php', false],
            'dots are literal' => ['pub/index.php', 'pub/indexXphp', false],
        ];
    }

    #[DataProvider('globs')]
    public function testMatches(string $glob, string $path, bool $expected): void
    {
        $this->assertSame($expected, PathMatcher::matches($path, $glob));
    }

    public function testStaticPrefix(): void
    {
        $this->assertSame('vendor/magento/module-payment', PathMatcher::staticPrefix('vendor/magento/module-payment/**/*.php'));
        $this->assertSame('app/etc', PathMatcher::staticPrefix('app/etc/*.xml'));
        $this->assertSame('', PathMatcher::staticPrefix('*.php'));
        $this->assertSame('composer.lock', PathMatcher::staticPrefix('composer.lock'));
    }

    public function testIsUnder(): void
    {
        $this->assertTrue(PathMatcher::isUnder('pub/media/a/b.png', ['pub/media']));
        $this->assertTrue(PathMatcher::isUnder('pub/media', ['pub/media/']));
        $this->assertFalse(PathMatcher::isUnder('pub/mediafoo/b.png', ['pub/media']));
    }
}

<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\UploadInspector as I;

class UploadInspectorTest extends TestCase
{
    private const BLOCKED = ['php', 'phtml', 'phar', 'htaccess', 'ini', 'svg', 'svgz', 'sh', 'pl'];
    private const PNG = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    private const JPEG = "\xFF\xD8\xFF\xE0\x00\x10JFIF";

    public static function names(): array
    {
        return [
            'php' => ['shell.php', [I::REASON_BLOCKED_EXTENSION]],
            'upper case' => ['SHELL.PHTML', [I::REASON_BLOCKED_EXTENSION]],
            'double extension' => ['shell.php.png', [I::REASON_DOUBLE_EXTENSION]],
            'double php7' => ['x.php7.jpg', [I::REASON_DOUBLE_EXTENSION]],
            'htaccess' => ['.htaccess', [I::REASON_BLOCKED_EXTENSION]],
            'user.ini' => ['.user.ini', [I::REASON_BLOCKED_EXTENSION]],
            'plain image' => ['product-01.jpg', []],
            'domain in name' => ['acme.com.png', []],
            'polish shop' => ['sklep.pl.png', []],
            'dots' => ['report..final.pdf', []],
            'no extension' => ['README', []],
        ];
    }

    #[DataProvider('names')]
    public function testInspectName(string $name, array $expected): void
    {
        $this->assertSame($expected, (new I())->inspectName($name, self::BLOCKED));
    }

    public static function contents(): array
    {
        return [
            'real png' => ['png', self::PNG, [], []],
            'png named jpg is not a threat' => ['jpg', self::PNG, [], []],
            'real webp' => ['webp', "RIFF\x10\x00\x00\x00WEBPVP8 ", [], []],
            'gif' => ['gif', 'GIF89a' . "\x01\x00", [], []],
            'php in a png' => ['png', self::PNG . "<?php system(\$_GET['c']); ?>", [], [I::REASON_PHP_CODE]],
            'php without image header' => ['jpg', "<?php eval(\$_POST[1]);", [], [I::REASON_MAGIC_MISMATCH, I::REASON_PHP_CODE]],
            'text named png' => ['png', 'hello', [], [I::REASON_MAGIC_MISMATCH]],
            'phar stub in gif' => ['gif', "GIF89a<?php __HALT_COMPILER(); ?>", [], [I::REASON_PHP_CODE, I::REASON_PHAR_STUB]],
            'svg with script' => ['svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', [], [I::REASON_SVG_SCRIPT]],
            'svg onload' => ['svg', '<?xml version="1.0"?><svg onload="alert(1)"/>', [], [I::REASON_SVG_SCRIPT]],
            'svg content named xml' => ['xml', '<svg><a href="javascript:alert(1)">x</a></svg>', [], [I::REASON_SVG_SCRIPT]],
            'clean svg' => ['svg', '<svg xmlns="http://www.w3.org/2000/svg" monochrome="1"><path d="M0 0"/></svg>', [], []],
            'zip with php' => ['zip', "PK\x03\x04", ['images/a.jpg', 'x/shell.php'], [I::REASON_ARCHIVE_EXECUTABLE]],
            'phar as zip' => ['zip', "PK\x03\x04", ['.phar/stub.php', 'a.txt'], [I::REASON_ARCHIVE_EXECUTABLE]],
            'clean zip' => ['zip', "PK\x03\x04", ['images/a.jpg', 'readme.txt'], []],
            'csv with system(' => ['csv', "sku,description\nabc,\"calls system( now\"", [], []],
        ];
    }

    #[DataProvider('contents')]
    public function testInspectContent(string $extension, string $head, array $entries, array $expected): void
    {
        $this->assertSame($expected, (new I())->inspectContent($extension, $head, $entries));
    }

    public function testSniff(): void
    {
        $this->assertSame('png', I::sniff(self::PNG));
        $this->assertSame('jpeg', I::sniff(self::JPEG));
        $this->assertSame('svg', I::sniff("<?xml version=\"1.0\"?>\n<!-- x -->\n<svg/>"));
        $this->assertSame('php', I::sniff("<?php\n"));
        $this->assertSame('unknown', I::sniff('hello'));
    }

    public function testBlockedExtensionsParsingSurvivesArraysAndPunctuation(): void
    {
        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(fn (string $path) => match ($path) {
            'samjuk_security_integrity/upload/blocked_extensions' => ['list' => ' .PHP, phtml;*.svg  sh|', 'extra' => 'phar'],
            default => null,
        });
        $scopeConfig->method('isSetFlag')->willReturnCallback(fn (string $path) => $path === 'samjuk_security_integrity/upload/allow_svg');

        $this->assertSame(['php', 'phtml', 'sh', 'phar'], (new Config($scopeConfig))->getBlockedExtensions());
    }
}

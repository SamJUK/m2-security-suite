<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Service\ExecutableDetector;

class ExecutableDetectorTest extends TestCase
{
    public static function names(): array
    {
        return [
            ['pub/media/catalog/product/cache/x.php', 'executable_extension'],
            ['pub/media/custom_options/quote/a/b/SHELL.PHTML', 'executable_extension'],
            ['pub/media/wysiwyg/x.php7', 'executable_extension'],
            ['pub/media/x.phar', 'executable_extension'],
            ['pub/media/x.pht', 'executable_extension'],
            ['pub/media/x.phps', 'executable_extension'],
            ['var/tmp/run.sh', 'executable_extension'],
            ['pub/media/cgi-bin/x.cgi', 'executable_extension'],
            ['pub/media/.htaccess', 'htaccess'],
            ['pub/static/frontend/.user.ini', 'user_ini'],
            ['pub/media/php.ini', 'ini'],
            ['var/tmp/php.ini', null],
            ['pub/media/catalog/product/a/b/image.jpg', null],
            ['pub/media/catalog/product/a/b/image.php.jpg', null],
            ['pub/static/frontend/Magento/luma/en_US/js/phpinfo.js', null],
        ];
    }

    #[DataProvider('names')]
    public function testByName(string $path, ?string $expected): void
    {
        $this->assertSame($expected, (new ExecutableDetector())->byName($path));
    }

    public static function contents(): array
    {
        return [
            'php tag' => ["<?php system(\$_GET['c']);", 'php_tag'],
            'upper case php tag after gif header' => ["GIF89a\n<?PHP\neval(\$_POST[1]);", 'php_tag'],
            'short echo with variable' => ['<?=$_GET[0]?>', 'php_tag'],
            'short echo with call' => ['<?= system("id") ?>', 'php_tag'],
            'shebang' => ["#!/bin/sh\ncurl x | sh", 'shebang'],
            'phar stub' => ["\x00\x00__HALT_COMPILER(); ?>", 'phar_stub'],
            'png' => ["\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", null],
            'random short echo in binary' => ["\xff\xd8\xff\xe0<?=\x93\x01", null],
            'xml declaration' => ['<?xml version="1.0"?><svg/>', null],
            'php word without whitespace' => ['<?phpx', null],
            'shebang not at start' => ["data #!/bin/sh", null],
        ];
    }

    #[DataProvider('contents')]
    public function testByContent(string $head, ?string $expected): void
    {
        $this->assertSame($expected, (new ExecutableDetector())->byContent($head));
    }

    public function testPrintableEscapesBinaryAndKeepsText(): void
    {
        $this->assertSame('<?php \x00\xff', ExecutableDetector::printable("<?php \x00\xff"));
    }
}

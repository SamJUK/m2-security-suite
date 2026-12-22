<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Service\Quarantine;

class QuarantineTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/samjuk_integrity_quarantine_' . bin2hex(random_bytes(4));
        mkdir($this->root . '/pub/media/wysiwyg', 0777, true);
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->root));
    }

    public function testMovesFileUnderItsHashWithoutItsExtension(): void
    {
        $payload = "<?php system(\$_GET['c']);";
        file_put_contents($this->root . '/pub/media/wysiwyg/shell.php', $payload);

        $directoryList = $this->createMock(DirectoryList::class);
        $directoryList->method('getRoot')->willReturn($this->root);
        $directoryList->method('getPath')->with(DirectoryList::VAR_DIR)->willReturn($this->root . '/var');

        $target = (new Quarantine($directoryList))->move('pub/media/wysiwyg/shell.php', ['reason' => 'executable_extension']);

        $this->assertSame('var/security_quarantine/' . sha1($payload) . '.bin', $target);
        $this->assertFileDoesNotExist($this->root . '/pub/media/wysiwyg/shell.php');
        $this->assertSame($payload, file_get_contents($this->root . '/' . $target));
        $this->assertSame('0600', substr(sprintf('%o', fileperms($this->root . '/' . $target)), -4));

        $manifest = json_decode((string) file_get_contents($this->root . '/var/security_quarantine/' . sha1($payload) . '.json'), true);
        $this->assertSame('pub/media/wysiwyg/shell.php', $manifest['origins'][0]['path']);
        $this->assertSame('executable_extension', $manifest['origins'][0]['reason']);
        $this->assertSame([], glob($this->root . '/var/security_quarantine/*.php'));
    }

    public function testRefusesSymlinks(): void
    {
        symlink('/etc/hostname', $this->root . '/pub/media/link.php');
        $directoryList = $this->createMock(DirectoryList::class);
        $directoryList->method('getRoot')->willReturn($this->root);

        $this->expectException(\RuntimeException::class);
        (new Quarantine($directoryList))->move('pub/media/link.php');
    }
}

<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Console\Command;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\FlagManager;
use Magento\Framework\Lock\LockManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use SamJUK\SecurityBase\Api\SecurityEventRepositoryInterface;
use SamJUK\SecurityBase\Model\SecurityEvent;
use SamJUK\SecurityBase\Model\SecurityEventFactory;
use SamJUK\SecurityBase\Api\DeploymentActionInterface;
use SamJUK\SecurityBase\Console\Command\DeployCommand;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\Deployment;
use SamJUK\SecurityBase\Service\AlertService;
use Symfony\Component\Console\Tester\CommandTester;

class DeployCommandTest extends TestCase
{
    private array $history = [];
    private \PDO $db;
    private int $updates = 0;
    private int $commits = 0;
    private int $rollbacks = 0;
    private bool $flagWritable = true;
    private int $published = 0;
    private array $reports = [];
    private bool $reportingFails = false;
    private bool $locked = false;
    private bool $writable = true;

    protected function setUp(): void
    {
        $this->db = new \PDO('sqlite::memory:');
        $this->db->exec("CREATE TABLE manifest (hash TEXT); INSERT INTO manifest VALUES ('old')");
        $this->db->exec('CREATE TABLE events (revision TEXT)');
    }

    public function testResyncAndRollback(): void
    {
        $cli = $this->command();
        $args = ['--revision' => 'registry.example/app:main-1@sha256:abcd', '--environment' => 'production'];
        self::assertSame(0, $cli->execute($args + ['--refresh' => 'composer']));
        self::assertSame(0, $cli->execute($args + ['--refresh' => 'composer']));
        self::assertStringContainsString('already recorded', $cli->getDisplay());
        self::assertSame(1, $this->updates);
        self::assertCount(1, $this->history);
        self::assertSame(['composer.lock'], $this->history[0]['paths']);
        self::assertSame('production', $this->history[0]['environment']);
        self::assertSame(0, $cli->execute(['--revision' => 'next'] + $args));
        self::assertSame([], $this->history[1]['paths']);
        self::assertSame(1, $this->updates);
        self::assertSame(0, $cli->execute($args + ['--refresh' => 'composer']));
        self::assertSame(2, $this->updates);
        self::assertSame(3, $this->commits);
        self::assertCount(3, $this->reports);
        foreach ($this->history as $index => $release) {
            self::assertSame(['suite.deployed', $release, $index + 1], $this->reports[$index]);
        }
        self::assertFalse($this->locked);
    }

    public function testReportingErrorCannotFailACommittedDeployment(): void
    {
        $this->reportingFails = true;
        $cli = $this->command();
        $args = ['--revision' => 'one', '--environment' => 'prod', '--refresh' => 'composer'];
        self::assertSame(0, $cli->execute($args));
        self::assertSame(0, $cli->execute($args));
        self::assertSame(1, $this->commits);
        self::assertSame(1, $this->published);
    }

    public function testFlagFailureCannotAnnounceADeployment(): void
    {
        $cli = $this->command();
        $args = ['--revision' => 'one', '--environment' => 'prod', '--refresh' => 'composer'];
        $this->flagWritable = false;
        try {
            $cli->execute($args);
            self::fail('Expected flag write failure');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('history', $e->getMessage());
        }
        self::assertSame(0, $this->published);
        self::assertSame('old', $this->db->query('SELECT hash FROM manifest')->fetchColumn());
        self::assertSame(0, (int) $this->db->query('SELECT COUNT(*) FROM events')->fetchColumn());
        self::assertSame(1, $this->rollbacks);
        $this->flagWritable = true;
        self::assertSame(0, $cli->execute($args));
        self::assertSame(1, $this->published);
        self::assertSame('new', $this->db->query('SELECT hash FROM manifest')->fetchColumn());
        self::assertSame(['one'], $this->db->query('SELECT revision FROM events')->fetchAll(\PDO::FETCH_COLUMN));
    }

    public function testMissingHistoryRollsBackAndAllowsRetry(): void
    {
        $cli = $this->command();
        $args = ['--revision' => 'build1', '--environment' => 'prod', '--refresh' => 'composer'];
        $this->writable = false;
        try {
            $cli->execute($args);
            self::fail('Expected event failure');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('history', $e->getMessage());
        }
        self::assertSame(1, $this->rollbacks);
        self::assertFalse($this->locked);
        self::assertSame([], $this->history);
        $this->writable = true;
        self::assertSame(0, $cli->execute($args));
        self::assertSame(1, $this->commits);
    }

    public function testInvalidInputAndContentionNeverUpdateFiles(): void
    {
        $cli = $this->command();
        $args = ['--revision' => 'build1', '--environment' => 'prod', '--refresh' => 'composer'];
        foreach ([['--revision' => ''], ['--environment' => "x\ny"], ['--refresh' => 'all'], []] as $input) {
            $this->locked = !$input;
            try {
                $cli->execute($input + $args);
                self::fail('Unexpected deployment');
            } catch (\InvalidArgumentException | \RuntimeException $e) {
                self::assertNotEmpty($e->getMessage());
            }
        }
        self::assertSame(0, $this->updates);
        self::assertSame([], $this->history);
    }

    private function command(): CommandTester
    {
        $config = $this->createStub(Config::class);
        $config->method('isEnabled')->willReturn(true);
        $locks = $this->createStub(LockManagerInterface::class);
        $locks->method('lock')->willReturnCallback(fn () => !$this->locked && ($this->locked = true));
        $locks->method('unlock')->willReturnCallback(fn () => !($this->locked = false));
        $db = $this->createStub(AdapterInterface::class);
        $db->method('beginTransaction')->willReturnCallback(function () use ($db) {
            $this->db->beginTransaction();
            return $db;
        });
        $db->method('commit')->willReturnCallback(function () use ($db) {
            $this->db->commit();
            $this->commits++;
            return $db;
        });
        $db->method('rollBack')->willReturnCallback(function () use ($db) {
            $this->db->rollBack();
            $this->rollbacks++;
            return $db;
        });
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($db);
        $flags = $this->createStub(FlagManager::class);
        $flags->method('getFlagData')->willReturnCallback(fn () => end($this->history) ?: null);
        $flags->method('saveFlag')->willReturnCallback(function ($key, $data) {
            if (!$this->flagWritable) {
                return false;
            }
            $this->history[] = $data;
            return true;
        });
        $factory = $this->createStub(SecurityEventFactory::class);
        $factory->method('create')->willReturnCallback(fn () => $this->getMockBuilder(SecurityEvent::class)
            ->disableOriginalConstructor()->onlyMethods(['getStoreUrl'])->getMock());
        $events = $this->createStub(SecurityEventRepositoryInterface::class);
        $events->method('save')->willReturnCallback(function ($event) {
            if ($this->writable) {
                $this->db->prepare('INSERT INTO events VALUES (?)')->execute([$event->getEventData()['revision']]);
                $event->setEventId(1);
            }
            return $event;
        });
        $alerts = $this->createStub(AlertService::class);
        $alerts->method('processEvent')->willReturnCallback(function ($event) {
            $this->reports[] = [$event->getEventType(), $event->getEventData(), $this->commits];
            $this->published++;
            if ($this->reportingFails) {
                throw new \RuntimeException('Store unavailable');
            }
        });
        $action = $this->createStub(DeploymentActionInterface::class);
        $action->method('apply')->willReturnCallback(function () {
            $this->db->exec("UPDATE manifest SET hash = 'new'");
            $this->updates++;
            return ['composer.lock'];
        });
        return new CommandTester(new DeployCommand(new Deployment(
            $config, $locks, $flags, $resource, $factory, $events, $alerts, new NullLogger(), ['composer' => $action]
        )));
    }
}

<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Magento\Framework\HTTP\Header;
use SamJUK\SecurityBase\Api\SecurityEventRepositoryInterface;
use SamJUK\SecurityBase\Model\SecurityEvent;
use SamJUK\SecurityBase\Model\SecurityEventFactory;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\DiscordMessage;
use SamJUK\SecurityBase\Service\Alert\Dispatcher;
use SamJUK\SecurityBase\Service\Alert\HttpPoster;
use SamJUK\SecurityBase\Service\Alert\JsonlExporter;
use SamJUK\SecurityBase\Service\Alert\SlackAlertHandler;
use SamJUK\SecurityBase\Service\Alert\Throttle;
use SamJUK\SecurityBase\Service\AlertService;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;
use SamJUK\SecurityBase\Test\Unit\Fake\FakeChannel;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\DriftStore;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use SamJUK\SecurityIntegrity\Service\FileHasher;
use SamJUK\SecurityIntegrity\Service\Manifest;
use SamJUK\SecurityIntegrity\Service\ManifestBuilder;
use SamJUK\SecurityIntegrity\Service\ManifestStore;

class ManifestAlertTest extends TestCase
{
    private const OLD = ['hash' => 'old', 'size' => 10, 'mode' => '0644'];
    private const NEW = ['hash' => 'new', 'size' => 10, 'mode' => '0644'];
    private const PAIR = ['composer.lock', 'vendor/composer/installed.json'];
    private array $queued = [];
    private array $sync = [];

    public function testComposerScanGroupsOnlyDiscordAndIgnoresAlreadyOpenChanges(): void
    {
        $paths = [...self::PAIR, 'vendor/composer/autoload_static.php', 'vendor/composer/autoload_classmap.php'];
        $manifest = $this->manifest(array_fill_keys($paths, self::OLD), array_fill_keys($paths, self::NEW));
        self::assertSame(4, $manifest->scan()['recorded']);
        self::assertCount(5, $this->queued['webhook']);
        self::assertCount(1, $this->queued['slack']);
        self::assertSame($this->queued['slack'], $this->sync);
        $embed = $this->embed();
        self::assertSame('CRITICAL · 4 file changes', $embed['title']);
        self::assertStringContainsString('Possible deployment', $embed['footer']['text']);
        foreach ($paths as $path) {
            self::assertStringContainsString('~ ' . $path, $embed['description']);
        }
        self::assertSame(0, $manifest->scan()['recorded']);
        self::assertCount(1, $this->queued['slack']);
    }

    public function testLargeScanCountsOverflowAndShowsCriticalChangesFirst(): void
    {
        $files = array_fill_keys(array_map(fn ($n) => "file-$n.txt", range(1, 30)), self::NEW);
        $files['vendor/composer/autoload_static.php'] = self::NEW;
        $result = $this->manifest(['old.txt' => self::OLD], $files)->scan();
        self::assertSame(32, $result['recorded']);
        self::assertCount(1, $this->queued['slack']);
        self::assertCount(26, $this->queued['webhook']);
        $embed = $this->embed();
        self::assertSame('CRITICAL · 32 file changes', $embed['title']);
        self::assertStringStartsWith("```diff\n+ vendor/composer/autoload_static.php\n", $embed['description']);
        self::assertStringEndsWith("\n+ 22 more\n```", $embed['description']);
    }

    public function testPathsCannotBreakTheFileList(): void
    {
        $path = "a\n```@everyone" . str_repeat('例', 300) . '.txt';
        $this->manifest(['old.txt' => self::OLD], [$path => self::NEW])->scan();
        $embed = $this->embed();
        self::assertSame('HIGH · 2 file changes', $embed['title']);
        self::assertSame([], $this->sync);
        self::assertSame(2, substr_count($embed['description'], '```'));
        self::assertSame(3, substr_count($embed['description'], "\n"));
        self::assertStringContainsString(".txt\n- old.txt", $embed['description']);
        self::assertLessThan(200, mb_strlen($embed['description']));
    }

    public function testAutomaticRebaselineStillReportsTheDeployment(): void
    {
        $this->manifest(array_fill_keys(self::PAIR, self::OLD), array_fill_keys(self::PAIR, self::NEW), auto: true)->scan();
        self::assertCount(1, $this->queued['slack']);
        self::assertStringContainsString('2 vendor/composer file(s) rebaselined', $this->embed()['description']);
    }

    public function testAutomaticRebaselineStillAlertsWhenTheAuditPayloadIsTruncated(): void
    {
        $paths = self::PAIR;
        for ($n = 0; $n < 48; $n++) {
            $paths[] = 'vendor/' . str_repeat(str_repeat('例', 60) . '/', 4) . $n . '.php';
        }
        $this->manifest(array_fill_keys($paths, self::OLD), array_fill_keys($paths, self::NEW), auto: true)->scan();
        self::assertCount(1, $this->queued['webhook']);
        self::assertCount(1, $this->queued['slack'] ?? []);
        self::assertStringContainsString('50 vendor/composer file(s) rebaselined', $this->embed()['description']);
    }

    public function testAutomaticRebaselineStillAlertsWhenTheAuditWriteFails(): void
    {
        $this->manifest(array_fill_keys(self::PAIR, self::OLD), array_fill_keys(self::PAIR, self::NEW),
            auto: true, failDeploy: true)->scan();
        self::assertArrayNotHasKey('webhook', $this->queued);
        self::assertCount(1, $this->queued['slack'] ?? []);
        self::assertStringStartsWith('HIGH · ', $this->embed()['title']);
        self::assertStringContainsString('2 vendor/composer file(s) rebaselined', $this->embed()['description']);
    }

    public function testSlackStillReceivesIndividualAlerts(): void
    {
        $this->manifest(array_fill_keys(self::PAIR, self::OLD), array_fill_keys(self::PAIR, self::NEW), false)->scan();
        self::assertCount(3, $this->queued['slack']);
        self::assertCount(3, $this->queued['webhook']);
    }

    public function testAnOpenComposerPairDoesNotLabelNewUnrelatedDriftAsADeployment(): void
    {
        $before = array_fill_keys(self::PAIR, self::OLD);
        $after = array_fill_keys(self::PAIR, self::NEW) + ['index.php' => self::NEW];
        $result = $this->manifest($before, $after, open: self::PAIR)->scan();
        self::assertSame(1, $result['recorded']);
        self::assertSame('CRITICAL · 1 file change', $this->embed()['title']);
        self::assertStringContainsString('+ index.php', $this->embed()['description']);
        self::assertStringNotContainsString('deployment', $this->embed()['footer']['text']);
    }

    public function testLargeComposerScanSurvivesTruncatedEventData(): void
    {
        $paths = self::PAIR;
        for ($n = 0; $n < 125; $n++) {
            $paths[] = 'vendor/' . str_repeat('例', 110) . $n . '.php';
        }
        $result = $this->manifest(array_fill_keys($paths, self::OLD), array_fill_keys($paths, self::NEW))->scan();
        self::assertSame(127, $result['recorded']);
        self::assertSame('CRITICAL · 127 file changes', $this->embed()['title']);
        self::assertStringContainsString('Possible deployment', $this->embed()['footer']['text']);
        self::assertStringContainsString('+ 117 more', $this->embed()['description']);
    }

    public function testBrokenChannelDoesNotStopRecordingOrOtherChannels(): void
    {
        $result = $this->manifest(['index.php' => self::OLD], [], broken: true)->scan();
        self::assertSame(1, $result['recorded']);
        self::assertCount(1, $this->queued['webhook']);
        self::assertArrayNotHasKey('slack', $this->queued);
    }

    public function testInterruptedScanFlushesRecordedChangesAndStartsFresh(): void
    {
        $manifest = $this->manifest(['index.php' => self::OLD, 'other.txt' => self::OLD], [], failOnce: 'other.txt');
        try {
            $manifest->scan();
            self::fail('Expected drift storage failure');
        } catch (\RuntimeException $e) {
            self::assertSame('Storage failed', $e->getMessage());
        }
        self::assertSame('CRITICAL · 1 file change', $this->embed()['title']);
        self::assertStringContainsString('- index.php', $this->embed()['description']);
        self::assertSame(1, $manifest->scan()['recorded']);
        self::assertCount(2, $this->queued['slack']);
        self::assertSame('HIGH · 1 file change', $this->embed(1)['title']);
        self::assertStringContainsString('- other.txt', $this->embed(1)['description']);
    }

    public function testCriticalDriftSurvivesAnEventWriteFailure(): void
    {
        $manifest = $this->manifest(['index.php' => self::OLD, 'other.txt' => self::OLD], [], failCritical: true);
        self::assertSame(2, $manifest->scan()['recorded']);
        self::assertCount(1, $this->queued['webhook']);
        self::assertSame('CRITICAL · 2 file changes', $this->embed()['title']);
        self::assertSame($this->queued['slack'], $this->sync);
    }

    public function testDriftCanStillNotifyWhenNoFileEventWasSaved(): void
    {
        $manifest = $this->manifest(['index.php' => self::OLD], [], failCritical: true);
        self::assertSame(1, $manifest->scan()['recorded']);
        self::assertArrayNotHasKey('webhook', $this->queued);
        self::assertCount(1, $this->sync);
        self::assertSame('CRITICAL · 1 file change', $this->embed()['title']);
    }

    private function embed(int $index = 0): array
    {
        $config = $this->createStub(BaseConfig::class);
        $config->method('getDiscordProject')->willReturn('Shop');
        return DiscordMessage::fromAttachment($this->queued['slack'][$index]['attachments'][0], $config)['embeds'][0];
    }

    private function manifest(
        array $before,
        array $after,
        bool $discord = true,
        bool $auto = false,
        array $open = [],
        bool $broken = false,
        ?string $failOnce = null,
        bool $failCritical = false,
        bool $failDeploy = false
    ): Manifest
    {
        $config = $this->createStub(BaseConfig::class);
        $config->method('getSlackWebhookUrl')->willReturn(
            $discord ? 'https://discord.com/api/webhooks/123/example' : 'https://hooks.slack.com/services/x'
        );
        $config->method('isEnabled')->willReturn(true);
        if ($broken) {
            $config->method('isSlackEnabled')->willThrowException(new \RuntimeException('Channel unavailable'));
        } else {
            $config->method('isSlackEnabled')->willReturn(true);
        }
        $config->method('getSlackSeverityThreshold')->willReturn(Severity::HIGH);
        $config->method('isCriticalSyncEnabled')->willReturn(true);
        $payloads = [];
        $queue = $this->createStub(AlertQueue::class);
        $queue->method('enqueue')->willReturnCallback(function ($id, $channel, $payload) use (&$payloads) {
            $this->queued[$channel][] = $payload;
            $payloads[] = $payload;
            return count($payloads);
        });
        $dispatcher = $this->createStub(Dispatcher::class);
        $dispatcher->method('deliver')->willReturnCallback(function ($id) use (&$payloads) {
            $this->sync[] = $payloads[$id - 1];
            return 'sent';
        });
        $alerts = new AlertService(
            $config,
            new ChannelPool([
                new SlackAlertHandler($config, $this->createStub(HttpPoster::class)),
                new FakeChannel('webhook', Severity::HIGH, true, false),
            ]),
            new Throttle(new ArrayCache(), $config),
            $queue,
            $dispatcher,
            $this->createStub(JsonlExporter::class),
            new NullLogger()
        );
        $factory = $this->createStub(SecurityEventFactory::class);
        $factory->method('create')->willReturnCallback(fn () => $this->getMockBuilder(SecurityEvent::class)
            ->disableOriginalConstructor()->onlyMethods(['getStoreUrl'])->getMock());
        $repository = $this->createStub(SecurityEventRepositoryInterface::class);
        $repository->method('save')->willReturnCallback(function ($event) use ($failCritical, $failDeploy) {
            if ($failDeploy && $event->getEventType() === Manifest::EVENT_DEPLOY) {
                throw new \RuntimeException('Event write failed');
            }
            if ($failCritical && $event->getSeverity() === Severity::CRITICAL) {
                throw new \RuntimeException('Event write failed');
            }
            return $event;
        });
        $events = new EventLogger(new SecurityEventService(
            $repository,
            $factory,
            $alerts,
            $config,
            $this->createStub(ClientIp::class),
            $this->createStub(Header::class),
            new NullLogger()
        ));
        $builder = $this->createStub(ManifestBuilder::class);
        $builder->method('collect')->willReturn($after);
        $store = $this->createStub(ManifestStore::class);
        $store->method('all')->willReturn($before);
        $drifts = $this->createStub(DriftStore::class);
        $seen = array_fill_keys($open, true);
        $drifts->method('exists')->willReturnCallback(function ($source, $path) use (&$seen) {
            return isset($seen[$path]);
        });
        $drifts->method('record')->willReturnCallback(function ($source, $path) use (&$seen, &$failOnce) {
            if ($path === $failOnce) {
                $failOnce = null;
                throw new \RuntimeException('Storage failed');
            }
            return $seen[$path] = count($seen) + 1;
        });
        $settings = $this->createStub(Config::class);
        $settings->method('isDeployAutoRebaseline')->willReturn($auto);
        return new Manifest(
            $settings,
            $this->createStub(DirectoryList::class),
            $builder,
            $store,
            $drifts,
            $this->createStub(FileHasher::class),
            $events,
            $alerts
        );
    }
}

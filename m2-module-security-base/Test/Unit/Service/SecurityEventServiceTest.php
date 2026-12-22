<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;
use SamJUK\SecurityBase\Api\SecurityEventRepositoryInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\SecurityEventFactory;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\AlertService;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Service\ClientIp;
use Magento\Framework\HTTP\Header as HttpHeader;

class SecurityEventServiceTest extends TestCase
{
    private SecurityEventRepositoryInterface|MockObject $eventRepository;
    private SecurityEventFactory|MockObject $eventFactory;
    private AlertService|MockObject $alertService;
    private Config|MockObject $config;
    private ClientIp|MockObject $remoteAddress;
    private HttpHeader|MockObject $httpHeader;
    private LoggerInterface|MockObject $logger;
    private SecurityEventService $securityEventService;

    protected function setUp(): void
    {
        $this->eventRepository = $this->createMock(SecurityEventRepositoryInterface::class);
        $this->eventFactory = $this->createMock(SecurityEventFactory::class);
        $this->alertService = $this->createMock(AlertService::class);
        $this->config = $this->createMock(Config::class);
        $this->remoteAddress = $this->createMock(ClientIp::class);
        $this->httpHeader = $this->createMock(HttpHeader::class);
        $this->logger = $this->createMock(LoggerInterface::class);

        $this->securityEventService = new SecurityEventService(
            $this->eventRepository,
            $this->eventFactory,
            $this->alertService,
            $this->config,
            $this->remoteAddress,
            $this->httpHeader,
            $this->logger
        );
    }

    public function testCreateEventRejectsSeverityOutsideEnum(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->eventRepository->expects($this->never())->method('save');

        $this->expectException(\InvalidArgumentException::class);
        $this->securityEventService->createEvent('test.event', '<b>high</b>', 'TestModule', 'Test message');
    }

    public function testCreateEventRejectsLowercaseSeverity(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->securityEventService->createEvent('test.event', 'high', 'TestModule', 'Test message');
    }

    public function testCreateEventReturnsEventWithoutPersistingWhenDisabled(): void
    {
        $this->config->method('isEnabled')->willReturn(false);

        $event = $this->createMockEvent();
        $event->expects($this->once())->method('setEventType')->with('test.event')->willReturnSelf();
        $event->expects($this->once())->method('setSeverity')->with(Severity::HIGH)->willReturnSelf();
        $event->expects($this->once())->method('setModule')->with('testmodule')->willReturnSelf();
        $event->expects($this->once())->method('setMessage')->with('Test message')->willReturnSelf();

        $this->eventFactory->method('create')->willReturn($event);

        $this->eventRepository->expects($this->never())->method('save');
        $this->alertService->expects($this->never())->method('processEvent');

        $result = $this->securityEventService->createEvent(
            'test.event',
            Severity::HIGH,
            'TestModule',
            'Test message'
        );

        $this->assertSame($event, $result);
    }

    public function testCreateEventPersistsAndAlertsWhenEnabled(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn('192.168.1.1');
        $this->httpHeader->method('getHttpUserAgent')->willReturn('Mozilla/5.0');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->method('setSeverity')->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->eventRepository->expects($this->once())
            ->method('save')
            ->with($event);

        $this->alertService->expects($this->once())
            ->method('processEvent')
            ->with($event);

        $this->logger->expects($this->once())
            ->method('info')
            ->with($this->stringContains('Event logged'));

        $result = $this->securityEventService->createEvent(
            'test.event',
            Severity::HIGH,
            'TestModule',
            'Test message'
        );

        $this->assertSame($event, $result);
    }

    public function testCreateEventUsesProvidedIpAndUserAgent(): void
    {
        $this->config->method('isEnabled')->willReturn(true);

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->method('setSeverity')->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->expects($this->once())->method('setIpAddress')->with('10.0.0.1')->willReturnSelf();
        $event->expects($this->once())->method('setUserAgent')->with('CustomAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->remoteAddress->expects($this->never())->method('get');
        $this->httpHeader->expects($this->never())->method('getHttpUserAgent');

        $this->securityEventService->createEvent(
            'test.event',
            Severity::HIGH,
            'TestModule',
            'Test message',
            null,
            null,
            null,
            '10.0.0.1',
            'CustomAgent'
        );
    }

    public function testCreateEventLogsErrorWhenSaveFails(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn('192.168.1.1');
        $this->httpHeader->method('getHttpUserAgent')->willReturn('Mozilla/5.0');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->method('setSeverity')->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();

        $this->eventFactory->method('create')->willReturn($event);

        $this->eventRepository->method('save')
            ->willThrowException(new \Exception('Database error'));

        $this->logger->expects($this->once())
            ->method('error')
            ->with($this->stringContains('Failed to save security event'));

        $this->alertService->expects($this->never())->method('processEvent');

        $this->securityEventService->createEvent(
            'test.event',
            Severity::HIGH,
            'TestModule',
            'Test message'
        );
    }

    public function testCriticalCreatesEventWithCriticalSeverity(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn(ClientIp::UNKNOWN);
        $this->httpHeader->method('getHttpUserAgent')->willReturn('');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->expects($this->once())->method('setSeverity')->with(Severity::CRITICAL)->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->securityEventService->critical(
            'test.critical',
            'TestModule',
            'Critical event'
        );
    }

    public function testHighCreatesEventWithHighSeverity(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn(ClientIp::UNKNOWN);
        $this->httpHeader->method('getHttpUserAgent')->willReturn('');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->expects($this->once())->method('setSeverity')->with(Severity::HIGH)->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->securityEventService->high(
            'test.high',
            'TestModule',
            'High severity event'
        );
    }

    public function testMediumCreatesEventWithMediumSeverity(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn(ClientIp::UNKNOWN);
        $this->httpHeader->method('getHttpUserAgent')->willReturn('');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->expects($this->once())->method('setSeverity')->with(Severity::MEDIUM)->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->securityEventService->medium(
            'test.medium',
            'TestModule',
            'Medium severity event'
        );
    }

    public function testLowCreatesEventWithLowSeverity(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn(ClientIp::UNKNOWN);
        $this->httpHeader->method('getHttpUserAgent')->willReturn('');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->expects($this->once())->method('setSeverity')->with(Severity::LOW)->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->securityEventService->low(
            'test.low',
            'TestModule',
            'Low severity event'
        );
    }

    public function testInfoCreatesEventWithInfoSeverity(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn(ClientIp::UNKNOWN);
        $this->httpHeader->method('getHttpUserAgent')->willReturn('');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->expects($this->once())->method('setSeverity')->with(Severity::INFO)->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->securityEventService->info(
            'test.info',
            'TestModule',
            'Info event'
        );
    }

    public function testCreateEventWithEntityTypeAndId(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn(ClientIp::UNKNOWN);
        $this->httpHeader->method('getHttpUserAgent')->willReturn('');

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->method('setSeverity')->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->expects($this->once())->method('setEntityType')->with('order')->willReturnSelf();
        $event->expects($this->once())->method('setEntityId')->with('12345')->willReturnSelf();
        $event->method('setEventData')->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->securityEventService->createEvent(
            'test.event',
            Severity::HIGH,
            'TestModule',
            'Test message',
            'order',
            '12345'
        );
    }

    public function testCreateEventWithEventData(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $this->remoteAddress->method('get')->willReturn(ClientIp::UNKNOWN);
        $this->httpHeader->method('getHttpUserAgent')->willReturn('');

        $eventData = ['key' => 'value', 'count' => 5];

        $event = $this->createMockEvent();
        $event->method('setEventType')->willReturnSelf();
        $event->method('setSeverity')->willReturnSelf();
        $event->method('setModule')->willReturnSelf();
        $event->method('setMessage')->willReturnSelf();
        $event->method('setEntityType')->willReturnSelf();
        $event->method('setEntityId')->willReturnSelf();
        $event->expects($this->once())->method('setEventData')->with($eventData)->willReturnSelf();
        $event->method('setIpAddress')->willReturnSelf();
        $event->method('setUserAgent')->willReturnSelf();
        $event->method('getEventId')->willReturn(1);

        $this->eventFactory->method('create')->willReturn($event);

        $this->securityEventService->createEvent(
            'test.event',
            Severity::HIGH,
            'TestModule',
            'Test message',
            null,
            null,
            $eventData
        );
    }

    public function testCreateEventClipsEveryBoundColumnToItsLength(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $captured = [];
        $event = $this->createMockEvent();
        foreach (['EventType', 'Severity', 'Module', 'Message', 'EntityType', 'EntityId', 'EventData', 'IpAddress', 'UserAgent'] as $field) {
            $event->method('set' . $field)->willReturnCallback(function ($value) use (&$captured, $field, $event) {
                $captured[$field] = $value;
                return $event;
            });
        }
        $this->eventFactory->method('create')->willReturn($event);
        $this->eventRepository->expects($this->once())->method('save');

        $this->securityEventService->createEvent(
            str_repeat('t', 150),
            Severity::HIGH,
            str_repeat('m', 150),
            str_repeat('é', 800),
            str_repeat('y', 150),
            str_repeat('i', 150),
            ['blob' => str_repeat('x', 70000)],
            str_repeat('1', 60),
            str_repeat('u', 900)
        );

        $this->assertSame(100, mb_strlen($captured['EventType']));
        $this->assertSame(100, mb_strlen($captured['Module']));
        $this->assertSame(500, mb_strlen($captured['Message']));
        $this->assertStringEndsWith('…', $captured['Message']);
        $this->assertStringStartsWith('éé', $captured['Message']);
        $this->assertSame(100, mb_strlen($captured['EntityType']));
        $this->assertSame(100, mb_strlen($captured['EntityId']));
        $this->assertStringEndsWith('…', $captured['EntityId']);
        $this->assertSame(str_repeat('1', 45), $captured['IpAddress']);
        $this->assertSame(500, mb_strlen($captured['UserAgent']));
        $this->assertTrue($captured['EventData']['truncated']);
        $this->assertSame(70011, $captured['EventData']['bytes']);
        $this->assertLessThan(60000, strlen((string) json_encode($captured['EventData'])));
    }

    public function testCreateEventLeavesValuesWithinLimitsUntouched(): void
    {
        $this->config->method('isEnabled')->willReturn(true);
        $captured = [];
        $event = $this->createMockEvent();
        foreach (['EventType', 'Severity', 'Module', 'Message', 'EntityType', 'EntityId', 'EventData', 'IpAddress', 'UserAgent'] as $field) {
            $event->method('set' . $field)->willReturnCallback(function ($value) use (&$captured, $field, $event) {
                $captured[$field] = $value;
                return $event;
            });
        }
        $this->eventFactory->method('create')->willReturn($event);

        $message = str_repeat('é', 500);
        $this->securityEventService->createEvent('a.b.c', Severity::LOW, 'csp', $message, 'x', str_repeat('i', 100), ['k' => 'v'], '2001:db8::1', 'UA');

        $this->assertSame($message, $captured['Message']);
        $this->assertSame(str_repeat('i', 100), $captured['EntityId']);
        $this->assertSame(['k' => 'v'], $captured['EventData']);
        $this->assertSame('2001:db8::1', $captured['IpAddress']);
    }

    private function createMockEvent(): SecurityEventInterface|MockObject
    {
        return $this->createMock(SecurityEventInterface::class);
    }

    /**
     * @dataProvider moduleProvider
     */
    public function testNormaliseModule(string $input, string $expected): void
    {
        $this->assertSame($expected, SecurityEventService::normaliseModule($input));
    }

    public static function moduleProvider(): array
    {
        return [
            ['SecurityCarding', 'carding'],
            ['SamJUK_SecurityCustomerAccount', 'customeraccount'],
            ['security-hardening', 'hardening'],
            ['SecurityWebapi', 'webapi'],
            ['base', 'base'],
            ['SamJUK_SecurityBase', 'base'],
            ['Security', 'base'],
        ];
    }
}

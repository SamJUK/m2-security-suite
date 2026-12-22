<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\Inspector;

class Rule
{
    public const PHP_CLASS_REFERENCE = 'php_class_reference';
    public const SERIALIZED_OBJECT = 'serialized_object';
    public const TEMPLATE_DIRECTIVE = 'template_directive';
    public const XML_ENTITY = 'xml_entity';
    public const PHP_CODE = 'php_code';
    public const SUSPICIOUS_KEYS = 'suspicious_keys';
    public const OVERSIZED_ANONYMOUS_BODY = 'oversized_anonymous_body';

    public const ALL = [
        self::PHP_CLASS_REFERENCE,
        self::SERIALIZED_OBJECT,
        self::TEMPLATE_DIRECTIVE,
        self::XML_ENTITY,
        self::PHP_CODE,
        self::SUSPICIOUS_KEYS,
        self::OVERSIZED_ANONYMOUS_BODY,
    ];

    public function __construct(
        public readonly string $code,
        public readonly string $mode,
        public readonly ?string $pattern = null
    ) {
    }
}

<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

use Magento\Framework\Config\Dom\UrnResolver;

require getcwd() . '/vendor/autoload.php';

$resolver = new UrnResolver();
libxml_set_external_entity_loader([$resolver, 'registerEntityLoader']);
$count = 0;
foreach (glob(dirname(__DIR__) . '/m2-module-security-*') as $module) {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($module));
    foreach ($files as $file) {
        if ($file->getExtension() !== 'xml') {
            continue;
        }
        $document = new DOMDocument();
        if (!$document->load($file->getPathname(), LIBXML_NONET)) {
            exit(1);
        }
        $urn = $document->documentElement->getAttribute('xsi:noNamespaceSchemaLocation');
        if (!str_starts_with($urn, 'urn:magento:') || !$document->schemaValidate($resolver->getRealPath($urn))) {
            fwrite(STDERR, "Schema validation failed for $file\n");
            exit(1);
        }
        if ($document->documentElement->nodeName === 'listing') {
            $xpath = new DOMXPath($document);
            $primary = $xpath->evaluate('string(/listing/dataSource/dataProvider/settings/primaryFieldName)');
            $index = $xpath->evaluate('string(/listing/dataSource/settings/storageConfig/param[@name="indexField"])');
            if (!$primary || $index !== $primary) {
                fwrite(STDERR, "Grid cache needs indexField $primary in $file\n");
                exit(1);
            }
        }
        $count++;
    }
}
printf("%d XML files validated\n", $count);
exit($count > 0 ? 0 : 1);

<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

/**
 * Checks every <plugin> the suite declares against the method it wraps. Run from a Magento root:
 *   php <path-to-suite>/scripts/check-plugin-signatures.php
 * Exit code 1 when any plugin method does not match its target.
 */

declare(strict_types=1);

require getcwd() . '/vendor/autoload.php';

function typeOf(?ReflectionType $type): string
{
    return $type === null ? '' : ltrim((string) $type, '\\');
}

function allowsNull(?ReflectionType $type): bool
{
    return $type === null || $type->allowsNull();
}

/** Every value the target can receive for this parameter must fit the plugin's declared type. */
function compatible(?ReflectionType $target, ?ReflectionType $plugin): bool
{
    if ($plugin === null || typeOf($plugin) === 'mixed') {
        return true;
    }
    if ($target === null) {
        return false;
    }
    if (allowsNull($target) && !allowsNull($plugin)) {
        return false;
    }
    $pluginTypes = $plugin instanceof ReflectionUnionType ? $plugin->getTypes() : [$plugin];
    $targetTypes = $target instanceof ReflectionUnionType ? $target->getTypes() : [$target];
    foreach ($targetTypes as $t) {
        $name = ltrim($t->getName(), '?');
        if ($name === 'null') {
            continue;
        }
        $fits = false;
        foreach ($pluginTypes as $p) {
            $pName = ltrim($p->getName(), '?');
            if ($pName === $name
                || ($pName === 'callable' && $name === 'Closure')
                || ($pName === 'iterable' && $name === 'array')
                || (!$t->isBuiltin() && !$p->isBuiltin() && is_a($name, $pName, true))) {
                $fits = true;
                break;
            }
        }
        if (!$fits) {
            return false;
        }
    }
    return true;
}

$root = dirname(__DIR__);
$rows = [];
$absent = [];
$failures = 0;

foreach (glob($root . '/m2-module-security-*/etc{,/*}/di.xml', GLOB_BRACE) as $file) {
    $xml = simplexml_load_file($file);
    foreach ($xml->xpath('//type[plugin]') as $typeNode) {
        $type = ltrim((string) $typeNode['name'], '\\');
        foreach ($typeNode->plugin as $pluginNode) {
            if ((string) $pluginNode['disabled'] === 'true' || !isset($pluginNode['type'])) {
                continue;
            }
            $pluginClass = ltrim((string) $pluginNode['type'], '\\');
            $area = basename(dirname($file)) === 'etc' ? 'global' : basename(dirname($file));
            $module = basename(dirname($file, $area === 'global' ? 2 : 3));

            if (!class_exists($type) && !interface_exists($type)) {
                $rows[] = [$module, $area, $type, '-', $pluginClass, 'FAIL: target type not found'];
                $failures++;
                continue;
            }
            $target = new ReflectionClass($type);
            $plugin = new ReflectionClass($pluginClass);

            foreach ($plugin->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
                if (!preg_match('/^(before|around|after)(.+)$/', $method->getName(), $m)) {
                    continue;
                }
                [$kind, $targetMethod] = [$m[1], lcfirst($m[2])];
                $problems = [];

                if (!$target->hasMethod($targetMethod)) {
                    $absent[] = [$module, $area, $type, $targetMethod, $pluginClass . '::' . $method->getName()];
                    continue;
                }
                $targetRef = $target->getMethod($targetMethod);
                if (!$targetRef->isPublic() || $targetRef->isFinal() || $targetRef->isStatic()) {
                    $problems[] = 'target is not public, or is final or static';
                }
                if ($target->isFinal()) {
                    $problems[] = 'target class is final';
                }

                $params = $method->getParameters();
                $subject = array_shift($params);
                if ($subject === null) {
                    $problems[] = 'no $subject parameter';
                } elseif ($subject->getType() !== null && !$subject->getType()->isBuiltin()) {
                    $subjectType = typeOf($subject->getType());
                    if (!is_a($type, ltrim($subjectType, '?'), true) && !is_a(ltrim($subjectType, '?'), $type, true)) {
                        $problems[] = 'subject type ' . $subjectType . ' unrelated to ' . $type;
                    }
                }
                if ($kind === 'around') {
                    $proceed = array_shift($params);
                    if ($proceed === null || !in_array(typeOf($proceed->getType()), ['', 'callable', 'Closure'], true)) {
                        $problems[] = 'second parameter must be callable $proceed';
                    }
                }
                if ($kind === 'after') {
                    $result = array_shift($params);
                    if ($result === null) {
                        $problems[] = 'no $result parameter';
                    } elseif ($targetRef->hasReturnType() && !compatible($targetRef->getReturnType(), $result->getType())) {
                        $problems[] = sprintf('$result %s vs return %s', typeOf($result->getType()), typeOf($targetRef->getReturnType()));
                    }
                }

                $targetParams = $targetRef->getParameters();
                foreach ($params as $i => $param) {
                    if (!isset($targetParams[$i])) {
                        if (!$param->isOptional()) {
                            $problems[] = sprintf('extra required parameter $%s', $param->getName());
                        }
                        continue;
                    }
                    if (!compatible($targetParams[$i]->getType(), $param->getType())) {
                        $problems[] = sprintf(
                            '$%s %s vs target $%s %s',
                            $param->getName(),
                            typeOf($param->getType()) ?: 'untyped',
                            $targetParams[$i]->getName(),
                            typeOf($targetParams[$i]->getType()) ?: 'untyped'
                        );
                    }
                }
                if ($kind === 'before' && $method->hasReturnType() && !in_array(typeOf($method->getReturnType()), ['?array', 'array', 'void', 'null', 'array|null', 'mixed'], true)) {
                    $problems[] = 'before plugin must return ?array';
                }

                $failures += $problems ? 1 : 0;
                $rows[] = [$module, $area, $type, $targetMethod, $pluginClass . '::' . $method->getName(), $problems ? 'FAIL: ' . implode('; ', $problems) : 'ok'];
            }
        }
    }
}

// A plugin class shared across several types may carry methods that only some of them have;
// Magento skips those. It is a fault only when no registered target has the method.
foreach ($absent as $row) {
    $matched = array_filter($rows, fn (array $r) => $r[4] === $row[4] && $r[5] === 'ok');
    $rows[] = [...$row, $matched ? 'skipped: not on this target' : 'FAIL: no target has this method'];
    $failures += $matched ? 0 : 1;
}

echo "| Module | Area | Target | Method | Plugin | Result |\n|---|---|---|---|---|---|\n";
foreach ($rows as $row) {
    $row[0] = str_replace('m2-module-security-', '', $row[0]);
    echo '| ' . implode(' | ', $row) . " |\n";
}
$skipped = count(array_filter($rows, fn (array $r) => str_starts_with($r[5], 'skipped')));
printf("\n%d plugin methods checked, %d skipped as not on that target, %d failing\n", count($rows) - $skipped, $skipped, $failures);
exit($failures ? 1 : 0);

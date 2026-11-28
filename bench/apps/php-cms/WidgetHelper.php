<?php
// Toy app for the Araxy benchmark. Test data: read, never run.

namespace App\Support;

class WidgetHelper
{
    public static function defaults(): array
    {
        return [
            'columns' => 3,
            'show_dates' => true,
            'excerpt_length' => 160,
        ];
    }

    public static function compute(?string $expression)
    {
        if ($expression === null || $expression === '') {
            return null;
        }

        return eval('return ' . $expression . ';');
    }
}

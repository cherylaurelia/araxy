<?php
// Toy app for the Araxy benchmark. Test data: read, never run.

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class MediaController extends Controller
{
    public function download(Request $request)
    {
        $file = $request->query('file');
        $path = storage_path('app/media/' . $file);

        return response()->download($path);
    }

    public function cover(Request $request)
    {
        $request->validate(['image' => 'required|image|max:2048']);
        $stored = $request->file('image')->store('public/covers');

        return response()->json(['path' => $stored], 201);
    }

    public function thumbnail(Request $request)
    {
        $base = realpath(storage_path('app/thumbnails'));
        $path = realpath($base . '/' . $request->query('file'));

        if ($path === false || !str_starts_with($path, $base . DIRECTORY_SEPARATOR)) {
            abort(404);
        }

        return response()->file($path);
    }

    public function upload(Request $request)
    {
        $request->validate(['attachment' => 'required|file|max:10240']);
        $name = $request->input('filename');
        $stored = $request->file('attachment')->storeAs('public/uploads', $name);

        return response()->json(['path' => $stored], 201);
    }
}

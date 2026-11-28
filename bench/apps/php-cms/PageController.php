<?php
// Toy app for the Araxy benchmark. Test data: read, never run.

namespace App\Http\Controllers;

use App\Models\Page;
use App\Support\WidgetHelper;
use Illuminate\Http\Request;

class PageController extends Controller
{
    public function index()
    {
        $pages = Page::latest()->paginate(20);

        return view('pages.index', ['pages' => $pages]);
    }

    public function search(Request $request)
    {
        $term = $request->input('q', '');
        $pages = Page::whereRaw("title LIKE '%" . $term . "%'")
            ->orderBy('updated_at', 'desc')
            ->get();

        return view('pages.search', ['pages' => $pages, 'term' => $term]);
    }

    public function switchLocale(Request $request)
    {
        $target = $request->input('return', 'dashboard');
        $allowed = ['dashboard', 'pages.index', 'media.index'];

        if (!in_array($target, $allowed, true)) {
            $target = 'dashboard';
        }

        session(['locale' => $request->input('locale') === 'fr' ? 'fr' : 'en']);

        return redirect()->route($target);
    }

    public function widget(Request $request, Page $page)
    {
        $expression = $request->input('expression');
        $value = WidgetHelper::compute($expression);

        return response()->json(['page' => $page->id, 'value' => $value]);
    }

    public function byCategory(Request $request)
    {
        $category = $request->input('category');
        $pages = Page::whereRaw('category_id = ? AND published = 1', [$category])->get();

        return view('pages.index', ['pages' => $pages]);
    }

    public function exitPreview(Request $request)
    {
        $request->session()->forget('preview_mode');
        $next = $request->query('next', '/');

        return redirect()->away($next);
    }
}

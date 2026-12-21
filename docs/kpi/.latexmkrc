$pdf_mode = 4;
ensure_path('TEXINPUTS', './tex//');
$lualatex = 'lualatex -interaction=nonstopmode -file-line-error %O %S';
$out_dir = 'build';

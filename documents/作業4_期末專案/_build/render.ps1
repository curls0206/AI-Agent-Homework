# Fill the table of contents with Word, save the .docx, and export a PDF copy to check layout.
# Usage: render.ps1 -Folder <folder with .docx> -PdfFolder <output folder>
param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$PdfFolder)

function Write-Step($text) { [Console]::WriteLine($text); [Console]::Out.Flush() }

New-Item -ItemType Directory -Force $PdfFolder | Out-Null
Write-Step 'starting Word'
$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
    foreach ($file in Get-ChildItem -LiteralPath $Folder -Filter *.docx | Where-Object Name -notlike '~$*') {
        Write-Step "open $($file.Name)"
        $doc = $word.Documents.Open($file.FullName, $false, $false, $false)
        Write-Step 'update toc'
        foreach ($toc in $doc.TablesOfContents) { $toc.Update() }
        Write-Step 'save'
        $doc.Save()
        Write-Step 'export'
        $pdf = Join-Path $PdfFolder ($file.BaseName + '.pdf')
        $doc.ExportAsFixedFormat($pdf, 17)
        Write-Step ("{0}: {1} pages" -f $file.Name, $doc.ComputeStatistics(2))
        $doc.Close($false)
    }
}
finally {
    $word.Quit()
}

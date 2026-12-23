param(
    [string]$Source = "C:\Users\you\Documents\CP1_Final.docx",
    [string]$Output = "..\CP1_Final_Enhanced.docx"
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.IO.Compression

function Get-ParagraphText {
    param([System.Xml.XmlNode]$Paragraph, [System.Xml.XmlNamespaceManager]$Namespace)
    (($Paragraph.SelectNodes('.//w:t', $Namespace) | ForEach-Object { $_.InnerText }) -join '')
}

function Add-BodyParagraphBefore {
    param(
        [System.Xml.XmlDocument]$Document,
        [System.Xml.XmlNode]$Anchor,
        [System.Xml.XmlNode]$Reference,
        [System.Xml.XmlNamespaceManager]$Namespace,
        [string]$Text
    )
    $w = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
    $paragraph = $Document.CreateElement('w', 'p', $w)
    $referenceProperties = $Reference.SelectSingleNode('./w:pPr', $Namespace)
    if ($null -ne $referenceProperties) {
        [void]$paragraph.AppendChild($Document.ImportNode($referenceProperties, $true))
    }
    $run = $Document.CreateElement('w', 'r', $w)
    $referenceRunProperties = $Reference.SelectSingleNode('./w:r/w:rPr', $Namespace)
    if ($null -ne $referenceRunProperties) {
        [void]$run.AppendChild($Document.ImportNode($referenceRunProperties, $true))
    }
    $textNode = $Document.CreateElement('w', 't', $w)
    $textNode.InnerText = $Text
    [void]$run.AppendChild($textNode)
    [void]$paragraph.AppendChild($run)
    [void]$Anchor.ParentNode.InsertBefore($paragraph, $Anchor)
}

if (-not (Test-Path -LiteralPath $Source)) { throw "Source DOCX not found: $Source" }
$resolvedOutput = [IO.Path]::GetFullPath((Join-Path (Get-Location) $Output))
Copy-Item -LiteralPath $Source -Destination $resolvedOutput -Force

$archive = [IO.Compression.ZipFile]::Open($resolvedOutput, [IO.Compression.ZipArchiveMode]::Update)
try {
    $entry = $archive.GetEntry('word/document.xml')
    if ($null -eq $entry) { throw 'word/document.xml is missing from the DOCX' }
    $reader = [IO.StreamReader]::new($entry.Open())
    try { [xml]$document = $reader.ReadToEnd() } finally { $reader.Dispose() }
    $namespace = [System.Xml.XmlNamespaceManager]::new($document.NameTable)
    $namespace.AddNamespace('w', 'http://schemas.openxmlformats.org/wordprocessingml/2006/main')
    $paragraphs = $document.SelectNodes('//w:body/w:p', $namespace)

    $anchors = @{
        '3.9 Verification-Driven Adaptive Scheduler' = @(
            'The implemented scheduler now separates security trust from operational reliability. Security trust is computed from bounded, time-windowed evidence: verification-failure density, consecutive security failures, severity, and deterministic on-off behaviour. Operational reliability is updated only from transport and stale-result evidence; during correlated multi-agent network degradation, its penalty is scaled to avoid treating a shared outage as malicious conduct.',
            'The reliability profile has been extended with the states healthy, deprioritized, quarantined, probation, and recovered. A security threshold can quarantine an agent adaptively; after cooldown it may receive limited probation assignments, but a new security failure during probation immediately relapses to quarantine. Verified successful work is required before recovery, ensuring that trust is earned from the active authenticated transfer context.',
            'For reproducibility, every scheduling decision records its policy version, configuration digest, selected agent, candidate scores, exclusion reasons, security trust, operational reliability, performance score, capacity, fairness contribution, and shared-network condition. This causal trace supports later audit of the sequence from evidence to scheduling decision rather than relying only on aggregate summary logs.'
        )
        '3.13 Baseline Methods' = @(
            'The implemented experiment configuration also supports controlled ablations of security trust, operational trust, adaptive thresholding, quarantine, probation, exploration, shared-network awareness, selective reassignment, evidence decay, and on-off-pattern detection. The same source code and fault matrix are retained across these runs; only named configuration flags change, which makes the comparison attributable and reproducible.',
            'The planned CP2 formal matrix will compare performance-only, verification-only, verification-driven fixed-threshold, and dual-trust adaptive scheduling with fixed file, chunk, agent, seed, scenario, network, and policy/configuration fingerprints. Each key scenario is intended to be repeatable at 20 or more runs, and the generated study report will include medians, confidence intervals, pass/failure counts, and mode-versus-performance-only comparisons.',
            'The planned CP2 honest-agent validation set will separately measure false-positive rate, honest quarantine count, recovery latency, unnecessary reassignment, and completion impact for slow-but-honest agents, temporary timeouts, and shared network degradation. The preliminary smoke implementation indicates how operational or performance problems can be kept separate from security evidence; it is not a final VM result.',
            'The event log is additionally protected by a hash chain and an HMAC audit MAC bound to the transfer secret: every assignment, result, state transition, quarantine, and final event stores the previous event hash, its own SHA-256 digest, and a keyed authenticator. Offline analysis can verify the complete chain and fail closed with the require-event-chain and require-audit-mac options, providing authenticated provenance for the measured scheduling decisions. This is tamper-evident rather than absolutely immutable: the claim assumes the audit key and trusted verification boundary remain uncompromised, and JetStream remains at-least-once rather than exactly-once.'
        )
        'Appendix B: List of Figures and Tables' = @(
            'Implementation update (preliminary validation only): the prototype has passed automated package tests, manifest/keyring rejection tests, dual-trust scheduler tests, PowerShell/JSON configuration parsing, crash-point recovery checks, fuzz-target compilation, and live smoke transfers. The planned CP2 evaluation will contain the formal four-mode matrix, honest-agent false-positive experiment, six-profile ablation study, scaling, chunk sensitivity, and statistical tests. The smoke logs record completed chunk count, final reconstruction digest, requeues, policy digest, seed, experiment ID, ground-truth labels, causal scheduling events, and both a verifiable event hash chain and audit MAC. The receiver listener also applies bounded headers and idle-connection timeouts, while manifest output uses a flushed private temporary file before replacement. CP1 therefore treats formal experiments as planned evaluation; the executed smoke runs are preliminary validation and must not be presented as VM evidence.'
        )
    }
    foreach ($anchorText in $anchors.Keys) {
        $anchor = $paragraphs | Where-Object { (Get-ParagraphText $_ $namespace).Trim() -eq $anchorText } | Select-Object -First 1
        if ($null -eq $anchor) { throw "Anchor paragraph not found: $anchorText" }
        $reference = $anchor.PreviousSibling
        while ($null -ne $reference -and $reference.LocalName -ne 'p') { $reference = $reference.PreviousSibling }
        if ($null -eq $reference) { throw "No body paragraph before anchor: $anchorText" }
        foreach ($text in $anchors[$anchorText]) { Add-BodyParagraphBefore -Document $document -Anchor $anchor -Reference $reference -Namespace $namespace -Text $text }
    }

    $entry.Delete()
    $newEntry = $archive.CreateEntry('word/document.xml', [IO.Compression.CompressionLevel]::Optimal)
    $writer = [IO.StreamWriter]::new($newEntry.Open(), [Text.UTF8Encoding]::new($false))
    try { $document.Save($writer) } finally { $writer.Dispose() }
} finally {
    $archive.Dispose()
}

Write-Host "Enhanced DOCX created: $resolvedOutput"

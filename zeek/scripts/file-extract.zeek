# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# Ocellane — Extraction des fichiers transférés, pour l'analyse Yara (yara-scan/, docs/yara.md)
#
# Zeek extrait les fichiers vus sur HTTP, SMB, FTP, SMTP… dont le type MIME figure dans
# `mime_types` (exécutables, scripts, documents bureautiques, PDF, archives), dans
# /zeek/extract/ (volume `zeek-extract`, partagé avec le service yara-scan).
# Le fichier est complet quand sa ligne apparaît dans files.log (champ `extracted`) :
# yara-scan ne lit qu'à ce moment-là, puis efface le fichier (il ne garde que les
# fichiers reconnus par une règle, en quarantaine compressée et bornée).
#
# Variables d'environnement du conteneur zeek (.env) :
#   OCELLANE_FILE_EXTRACT=false        coupe l'extraction (yara-scan n'a alors plus rien à lire)
#   OCELLANE_EXTRACT_MAX_BYTES=n       taille maximale extraite par fichier (20 Mio par défaut) ;
#                                      au-delà, le début seulement est extrait (extracted_cutoff)

@load base/frameworks/files
@load base/files/extract

module OcellaneExtract;

export {
    ## Types MIME extraits. Aligné avec es_client._SUSPICIOUS_MIMES et les documents
    ## visés par les règles yara/rules/ocellane.yar (tests/test_yara.py le vérifie).
    const mime_types: set[string] = {
        # Exécutables et bibliothèques
        "application/x-dosexec",
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/x-executable",
        "application/x-elf",
        "application/x-mach-o-executable",
        # Scripts
        "application/x-sh",
        "application/x-shellscript",
        "text/x-shellscript",
        "application/javascript",
        "application/x-javascript",
        "application/x-python",
        "application/x-perl",
        "text/x-php",
        "application/x-php",
        "application/hta",
        # Documents bureautiques et PDF
        "application/pdf",
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/vnd.ms-office",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/rtf",
        "text/rtf",
        # Archives
        "application/zip",
        "application/x-rar",
        "application/x-7z-compressed",
        "application/gzip",
        "application/x-gzip",
        "application/x-iso9660-image",
        "application/vnd.ms-cab-compressed",
        "application/java-archive",
    } &redef;

    ## Taille maximale extraite par fichier, en octets.
    const default_max_bytes: count = 20971520 &redef;
}

global extract_enabled = T;
global max_bytes: count = default_max_bytes;

redef FileExtract::prefix = "/zeek/extract/";
redef FileExtract::default_limit = default_max_bytes;

event zeek_init()
    {
    if ( to_lower(getenv("OCELLANE_FILE_EXTRACT")) == "false" )
        extract_enabled = F;

    local v = getenv("OCELLANE_EXTRACT_MAX_BYTES");
    if ( v != "" && /^[0-9]+$/ == v )
        max_bytes = to_count(v);
    }

event file_sniff(f: fa_file, meta: fa_metadata)
    {
    if ( ! extract_enabled || ! meta?$mime_type )
        return;
    if ( meta$mime_type !in mime_types )
        return;
    # Nom : <protocole>-<fuid> ; yara-scan retrouve le fichier par le champ `extracted` de files.log.
    local fname = fmt("%s-%s", gsub(f$source, /[^A-Za-z0-9_]/, "_"), f$id);
    Files::add_analyzer(f, Files::ANALYZER_EXTRACT,
                        [$extract_filename=fname, $extract_limit=max_bytes]);
    }

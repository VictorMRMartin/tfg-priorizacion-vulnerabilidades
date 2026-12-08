package es.uclm.tfg.priorizacion.assetbase;

import java.util.List;

/** A product of endoflife.date: an operating system, a database, a web server... with its CPE (null if none). */
public record SoftwareProduct(String name, String label, String category, String cpe, List<SoftwareRelease> releases) {
}

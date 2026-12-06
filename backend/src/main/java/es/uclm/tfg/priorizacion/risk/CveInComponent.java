package es.uclm.tfg.priorizacion.risk;

import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.vulnerability.Cve;

/**
 * A CVE found in one component, with what is known about its exploitation: what the engine needs about the CVE.
 *
 * @param cve the CVE, with its CVSS impacts, attack vector and privileges
 * @param component where it was found (Apache, Ubuntu, a firmware...)
 * @param exploitation its EPSS and its date in KEV
 */
public record CveInComponent(Cve cve, Component component, Exploitation exploitation) {
}

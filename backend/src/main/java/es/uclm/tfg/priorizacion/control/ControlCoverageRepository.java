package es.uclm.tfg.priorizacion.control;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import es.uclm.tfg.priorizacion.scenario.BusinessService;

public interface ControlCoverageRepository extends JpaRepository<ControlCoverage, Long> {

	List<ControlCoverage> findByServiceScenarioCode(String scenarioCode);

	List<ControlCoverage> findByService(BusinessService service);

	Optional<ControlCoverage> findByServiceAndControl(BusinessService service, Control control);

}

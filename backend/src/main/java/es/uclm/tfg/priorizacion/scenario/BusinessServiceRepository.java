package es.uclm.tfg.priorizacion.scenario;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

public interface BusinessServiceRepository extends JpaRepository<BusinessService, Long> {

	List<BusinessService> findByScenarioCodeOrderByCode(String scenarioCode);

	Optional<BusinessService> findByScenarioCodeAndCode(String scenarioCode, String code);

}

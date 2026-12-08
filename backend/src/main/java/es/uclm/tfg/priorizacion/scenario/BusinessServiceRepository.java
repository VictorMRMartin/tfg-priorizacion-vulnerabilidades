package es.uclm.tfg.priorizacion.scenario;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface BusinessServiceRepository extends JpaRepository<BusinessService, Long> {

	List<BusinessService> findByScenarioCodeOrderByCode(String scenarioCode);

	/** For each scenario id: how many services it has (S1-18, list of catalogues). */
	@Query("select s.scenario.id, count(s) from BusinessService s group by s.scenario.id")
	List<Object[]> countByScenario();

	Optional<BusinessService> findByScenarioCodeAndCode(String scenarioCode, String code);

}

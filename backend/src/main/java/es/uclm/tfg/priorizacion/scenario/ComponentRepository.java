package es.uclm.tfg.priorizacion.scenario;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface ComponentRepository extends JpaRepository<Component, Long> {

	List<Component> findByScenarioCodeOrderByCode(String scenarioCode);

	/** For each scenario id: how many components it has (S1-18, list of catalogues). */
	@Query("select c.scenario.id, count(c) from Component c group by c.scenario.id")
	List<Object[]> countByScenario();

}

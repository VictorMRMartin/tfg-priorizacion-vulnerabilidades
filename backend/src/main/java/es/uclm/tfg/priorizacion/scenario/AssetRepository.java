package es.uclm.tfg.priorizacion.scenario;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AssetRepository extends JpaRepository<Asset, Long> {

	List<Asset> findByScenarioId(Long scenarioId);

}

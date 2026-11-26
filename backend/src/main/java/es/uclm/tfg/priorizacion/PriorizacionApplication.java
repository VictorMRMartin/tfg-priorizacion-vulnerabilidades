package es.uclm.tfg.priorizacion;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class PriorizacionApplication {

	public static void main(String[] args) {
		SpringApplication app = new SpringApplication(PriorizacionApplication.class);
		// "generate ..." or "poc ...": run the command and exit, without starting the web server
		if (args.length > 0 && !args[0].startsWith("--")) {
			app.setWebApplicationType(WebApplicationType.NONE);
		}
		app.run(args);
	}

}

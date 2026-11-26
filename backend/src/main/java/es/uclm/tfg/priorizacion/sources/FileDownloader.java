package es.uclm.tfg.priorizacion.sources;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/** Downloads whole files (EPSS CSV, KEV JSON) into the data folder, once. */
@Component
public class FileDownloader {

	private static final Logger log = LoggerFactory.getLogger(FileDownloader.class);

	private final RestClient restClient = RestClient.create();

	/**
	 * Returns target, downloading url into it first if the file isn't there yet. The file is written as
	 * target.part and renamed at the end, so a failed download never leaves a half file behind.
	 */
	public Path download(String url, Path target) {
		if (Files.exists(target)) {
			log.info("Using {}", target.toAbsolutePath().normalize());
			return target;
		}
		log.info("Downloading {}", url);
		byte[] body = restClient.get().uri(URI.create(url)).retrieve().body(byte[].class);
		Path part = target.resolveSibling(target.getFileName() + ".part");
		try {
			Files.createDirectories(target.getParent());
			Files.write(part, body);
			Files.move(part, target, StandardCopyOption.REPLACE_EXISTING);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not save " + url + " to " + target, e);
		}
		log.info("Saved {} ({} KB)", target.toAbsolutePath().normalize(), body.length / 1024);
		return target;
	}

}

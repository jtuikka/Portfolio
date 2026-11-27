import { Link } from "react-router-dom";

function slugify(id) {
  return id.toLowerCase().replace(/\s+/g, "-");
}

export default function ProjectsGrid({ projects, languages, t, linkState }) {
  const techIconBySlug = Object.fromEntries(
    languages.map(({ id, icon }) => [slugify(id), icon]),
  );

  return (
    <div className="projectsGrid">
      {projects.map((project) => (
        <Link
          key={project.id}
          to={`/projects/${project.id}`}
          state={linkState}
          className="projectCard"
          aria-label={`${t.common.open} ${project.name}`}
        >
          <div className="projectHeader">
            <div className="projectName">{project.name}</div>
            <div className="projectDescription">{project.description}</div>
          </div>

          <div className="projectFooter">
            <div className="projectTechRow" aria-label={`${project.name} ${t.common.technologies}`}>
              {project.technologies.map((tech) => {
                const icon = techIconBySlug[slugify(tech)];
                if (!icon) return null;
                return (
                  <img
                    key={tech}
                    src={icon}
                    alt={`${tech} ${t.common.icon}`}
                    className="projectTechIcon"
                    loading="lazy"
                    title={tech}
                  />
                );
              })}
            </div>
            {project.type && (
              <div className={`projectTag ${project.type === t.projects.school ? "tagSchool" : "tagPersonal"}`}>
                {project.type}
              </div>
            )}
          </div>
        </Link>
      ))}
    </div>
  );
}
